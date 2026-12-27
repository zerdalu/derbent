import type { AppRepository } from "@worker/repositories/app.repository";
import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { SessionRepository } from "@worker/repositories/session.repository";
import type { TokenRepository } from "@worker/repositories/token.repository";
import type { UserTokenVersionRepository } from "@worker/repositories/user-token-version.repository";
import type { UserRepository } from "@worker/repositories/user.repository";
import type { AuthPasswordService } from "@worker/services/auth-password.service";
import type { AuthSessionService } from "@worker/services/auth-session.service";
import { AppError } from "@worker/types/errors";
import type { LoginSuccessResult, TwoFactorMutationResult, UserRecord } from "@worker/types/models";
import { decryptTotpSecret, encryptTotpSecret, hashSessionRef } from "@worker/utils/crypto";
import { verifyTOTP } from "@worker/utils/totp";

const MAX_2FA_TOKEN_ATTEMPTS = 5;
const MAX_PASSWORD_STEPUP_ATTEMPTS = 5;
const MAX_SESSION_AGE_MS = 86400 * 1000;
const MAX_OAUTH_2FA_REAUTH_SESSION_AGE_MS = 15 * 60 * 1000;

export class AuthTwoFactorService {
  private readonly userRepo: UserRepository;
  private readonly tokenRepo: TokenRepository;
  private readonly userTokenVersionRepo: UserTokenVersionRepository;
  private readonly appRepo: AppRepository;
  private readonly auditLogRepo: AuditLogRepository;
  private readonly sessionService: AuthSessionService;
  private readonly passwordService: AuthPasswordService;
  private readonly sessionRepo: SessionRepository | undefined;
  private readonly masterKey: string | undefined;
  private readonly globalAllowLogins: boolean;

  constructor(
    userRepo: UserRepository,
    tokenRepo: TokenRepository,
    userTokenVersionRepo: UserTokenVersionRepository,
    appRepo: AppRepository,
    auditLogRepo: AuditLogRepository,
    sessionService: AuthSessionService,
    passwordService: AuthPasswordService,
    sessionRepo?: SessionRepository,
    masterKey?: string,
    globalAllowLogins = true,
  ) {
    this.userRepo = userRepo;
    this.tokenRepo = tokenRepo;
    this.userTokenVersionRepo = userTokenVersionRepo;
    this.appRepo = appRepo;
    this.auditLogRepo = auditLogRepo;
    this.sessionService = sessionService;
    this.passwordService = passwordService;
    this.sessionRepo = sessionRepo;
    this.masterKey = masterKey;
    this.globalAllowLogins = globalAllowLogins;
  }

  /**
   * Increments token_version unconditionally to revoke all other sessions, and rotates
   * the current session ID in KV so the elevated session receives a fresh identifier.
   */
  private async rotateVersionAndSession(user: UserRecord, activeSessionId?: string): Promise<TwoFactorMutationResult> {
    const newVersion = await this.userRepo.incrementTokenVersion(user.id);
    await this.userTokenVersionRepo.syncUserVersion(user.id, user.is_locked, newVersion);

    if (!activeSessionId || !this.sessionRepo) {
      return { rotatedSessionId: null, remainingSessionSeconds: 0 };
    }

    const activeSession = await this.sessionRepo.get(activeSessionId);
    await this.sessionRepo.delete(activeSessionId);

    if (!activeSession || activeSession.userId !== user.id) {
      return { rotatedSessionId: null, remainingSessionSeconds: 0 };
    }

    const elapsedMs = Math.max(0, Date.now() - activeSession.createdAt);
    const remainingMs = MAX_SESSION_AGE_MS - elapsedMs;
    if (remainingMs <= 0) {
      return { rotatedSessionId: null, remainingSessionSeconds: 0 };
    }

    const remainingSessionSeconds = Math.max(60, Math.ceil(remainingMs / 1000));
    const rotatedSessionId = crypto.randomUUID();
    await this.sessionRepo.create(
      rotatedSessionId,
      {
        ...activeSession,
        tokenVersion: newVersion,
      },
      remainingSessionSeconds,
    );

    return { rotatedSessionId, remainingSessionSeconds };
  }

  async verifyTwoFactorLogin(
    token: string,
    code: string,
    ip: string,
    userAgent: string,
    expectedAppId?: string | null,
  ): Promise<LoginSuccessResult> {
    const normalizedUa = userAgent.trim();
    if (!normalizedUa) {
      throw new AppError("Missing User-Agent header.", 400);
    }

    const loginData = await this.tokenRepo.getTwoFactorLoginData(token);
    if (!loginData) {
      throw new AppError("Session expired. Please log in again.", 401);
    }

    if (loginData.attempts >= MAX_2FA_TOKEN_ATTEMPTS) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    if ((loginData.appId ?? null) !== (expectedAppId ?? null)) {
      throw new AppError("Application context mismatch for two-factor verification.", 400);
    }

    if (loginData.userAgent !== normalizedUa) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      await this.auditLogRepo.log({
        action: "security_alert_hijack",
        userId: loginData.userId,
        ip,
        userAgent: normalizedUa,
        details: { reason: "2fa_user_agent_mismatch", expected: loginData.userAgent },
      });
      throw new AppError("Session invalid (Client Mismatch)", 401);
    }

    if (!this.globalAllowLogins) {
      throw new AppError("Logins are currently disabled.", 403);
    }

    if (loginData.appId) {
      const appRecord = await this.appRepo.findById(loginData.appId);
      if (!appRecord || appRecord.allow_logins === 0) {
        throw new AppError("Logins are currently disabled for this application.", 403);
      }
    }

    const user = await this.userRepo.findById(loginData.userId);
    if (!user || user.two_factor_enabled === 0 || !user.two_factor_secret) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      throw new AppError("Invalid request.", 400);
    }

    if (user.token_version !== loginData.tokenVersion) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      throw new AppError("Session expired. Please log in again.", 401);
    }

    if (user.is_locked === 1) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      await this.auditLogRepo.log({
        action: "login_failed_locked",
        userId: user.id,
        email: user.email,
        ip,
        userAgent: normalizedUa,
        details: loginData.appId ? { appId: loginData.appId, method: "2fa" } : { method: "2fa" },
      });
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    const priorUserAttempts = await this.tokenRepo.getTotpActionAttempts(user.id);
    if (priorUserAttempts >= MAX_2FA_TOKEN_ATTEMPTS) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    // Atomically reserve the attempt prior to TOTP verification to prevent concurrent burst bypass
    const [tokenAttempts, userAttempts] = await Promise.all([
      this.tokenRepo.incrementTwoFactorLoginAttempts(token),
      this.tokenRepo.incrementTotpActionAttempts(user.id),
    ]);
    const effectiveAttempts = Math.max(tokenAttempts, userAttempts);
    if (effectiveAttempts > MAX_2FA_TOKEN_ATTEMPTS) {
      await this.tokenRepo.deleteTwoFactorLoginToken(token);
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    const plainSecret = await decryptTotpSecret(user.two_factor_secret, this.masterKey, user.id);
    const isValid = await verifyTOTP(plainSecret, code);
    if (!isValid) {
      await this.auditLogRepo.log({
        action: "login_2fa_failed",
        userId: user.id,
        email: user.email,
        ip,
        userAgent: normalizedUa,
        details: { attempts: effectiveAttempts },
      });
      if (effectiveAttempts >= MAX_2FA_TOKEN_ATTEMPTS) {
        await this.tokenRepo.deleteTwoFactorLoginToken(token);
        throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
      }
      throw new AppError("Invalid two-factor code.", 400);
    }

    const claimedCode = await this.tokenRepo.tryMarkTotpCodeUsed(user.id, code, 90);
    if (!claimedCode) {
      throw new AppError("Code has already been used. Please wait for the next authenticator code.", 400);
    }

    const consumed = await this.tokenRepo.consumeTwoFactorLoginToken(token);
    if (!consumed) {
      throw new AppError("Session expired. Please log in again.", 401);
    }

    await this.tokenRepo.clearTotpActionAttempts(user.id);

    const sessionId = await this.sessionService.createSessionForUser(user, ip, normalizedUa);
    const sessionRef = await hashSessionRef(sessionId);

    await this.auditLogRepo.log({
      action: "login_success",
      userId: user.id,
      email: user.email,
      ip,
      userAgent: normalizedUa,
      details: loginData.appId ? { appId: loginData.appId, sessionRef, method: "2fa" } : { sessionRef, method: "2fa" },
    });

    return { requires2FA: false, sessionId };
  }

  /**
   * Enforces step-up re-authentication (currentPassword for password accounts, or a fresh
   * session for OAuth-only accounts) with dedicated password brute-force lockout + session revocation.
   */
  private async enforceStepUpReauth(
    user: UserRecord,
    action: "enable" | "disable",
    currentPassword: string | undefined,
    sessionCreatedAt: number | undefined,
    ip: string | undefined,
    userAgent: string | undefined,
  ): Promise<void> {
    const hasPassword = !user.phash.startsWith("OAUTH:");
    if (!hasPassword) {
      if (sessionCreatedAt === undefined || Date.now() - sessionCreatedAt > MAX_OAUTH_2FA_REAUTH_SESSION_AGE_MS) {
        throw new AppError(
          `Please sign in again before ${action === "enable" ? "enabling" : "disabling"} two-factor authentication.`,
          401,
          "REAUTH_REQUIRED",
        );
      }
      return;
    }

    if (!currentPassword) {
      throw new AppError(
        `Current password is required to ${action === "enable" ? "enable" : "disable"} two-factor authentication.`,
        400,
      );
    }

    const priorPwdAttempts = await this.tokenRepo.getPasswordChangeAttempts(user.id);
    if (priorPwdAttempts >= MAX_PASSWORD_STEPUP_ATTEMPTS) {
      if (action === "enable") {
        await this.tokenRepo.deleteTwoFactorSetupSecret(user.id);
      }
      throw new AppError("Too many failed password attempts. Please sign in again.", 429);
    }

    const pwdAttempts = await this.tokenRepo.incrementPasswordChangeAttempts(user.id, 900);
    if (pwdAttempts > MAX_PASSWORD_STEPUP_ATTEMPTS) {
      if (action === "enable") {
        await this.tokenRepo.deleteTwoFactorSetupSecret(user.id);
      }
      throw new AppError("Too many failed password attempts. Please sign in again.", 429);
    }

    const isPasswordValid = await this.passwordService.verifyPasswordSafe(currentPassword, user);
    if (!isPasswordValid) {
      await this.auditLogRepo.log({
        action: action === "enable" ? "2fa_enable_failed" : "2fa_disable_failed",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: { reason: "invalid_current_password", attempts: pwdAttempts },
      });
      if (pwdAttempts >= MAX_PASSWORD_STEPUP_ATTEMPTS) {
        if (action === "enable") {
          await this.tokenRepo.deleteTwoFactorSetupSecret(user.id);
        }
        const newVersion = await this.userRepo.incrementTokenVersion(user.id);
        await this.userTokenVersionRepo.syncUserVersion(user.id, user.is_locked, newVersion);
        throw new AppError("Too many failed password attempts. Please sign in again.", 429);
      }
      throw new AppError("Incorrect current password.", 400);
    }

    await this.tokenRepo.clearPasswordChangeAttempts(user.id);
  }

  async enableTwoFactor(
    userId: string,
    code: string,
    currentPassword?: string,
    ip?: string,
    userAgent?: string,
    activeSessionId?: string,
    sessionCreatedAt?: number,
  ): Promise<TwoFactorMutationResult> {
    const user = await this.userRepo.findById(userId);
    if (!user) {
      throw new AppError("Authentication required.", 401);
    }

    if (user.is_locked === 1) {
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    if (user.two_factor_enabled === 1) {
      await this.tokenRepo.deleteTwoFactorSetupSecret(userId);
      throw new AppError("Two-Factor Authentication is already enabled.", 400);
    }

    const secret = await this.tokenRepo.getTwoFactorSetupSecret(userId);
    if (!secret) {
      throw new AppError("Setup session expired. Please try again.", 400);
    }

    await this.enforceStepUpReauth(user, "enable", currentPassword, sessionCreatedAt, ip, userAgent);

    const priorAttempts = await this.tokenRepo.getTotpActionAttempts(userId);
    if (priorAttempts >= MAX_2FA_TOKEN_ATTEMPTS) {
      await this.tokenRepo.deleteTwoFactorSetupSecret(userId);
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    const attempts = await this.tokenRepo.incrementTotpActionAttempts(userId);
    if (attempts > MAX_2FA_TOKEN_ATTEMPTS) {
      await this.tokenRepo.deleteTwoFactorSetupSecret(userId);
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    const isValid = await verifyTOTP(secret, code);
    if (!isValid) {
      if (attempts >= MAX_2FA_TOKEN_ATTEMPTS) {
        await this.tokenRepo.deleteTwoFactorSetupSecret(userId);
        throw new AppError("Too many failed verification attempts. Setup session has been reset.", 429);
      }
      throw new AppError("Invalid code. Please try again.", 400);
    }

    const claimedCode = await this.tokenRepo.tryMarkTotpCodeUsed(userId, code, 90);
    if (!claimedCode) {
      throw new AppError("Code has already been used. Please wait for the next authenticator code.", 400);
    }

    const storedSecret = await encryptTotpSecret(secret, this.masterKey, userId);
    await this.tokenRepo.clearTotpActionAttempts(userId);
    await this.userRepo.enableTwoFactor(userId, storedSecret);
    await this.tokenRepo.deleteTwoFactorSetupSecret(userId);
    const rotation = await this.rotateVersionAndSession(user, activeSessionId);

    await this.auditLogRepo.log({
      action: "2fa_enabled",
      userId,
      email: user.email,
      ip,
      userAgent,
    });

    return rotation;
  }

  async disableTwoFactor(
    userId: string,
    code: string,
    currentPassword?: string,
    ip?: string,
    userAgent?: string,
    activeSessionId?: string,
    sessionCreatedAt?: number,
  ): Promise<TwoFactorMutationResult> {
    const user = await this.userRepo.findById(userId);
    if (!user || user.two_factor_enabled === 0 || !user.two_factor_secret) {
      throw new AppError("2FA is not enabled.", 400);
    }

    if (user.is_locked === 1) {
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    await this.enforceStepUpReauth(user, "disable", currentPassword, sessionCreatedAt, ip, userAgent);

    const priorAttempts = await this.tokenRepo.getTotpActionAttempts(userId);
    if (priorAttempts >= MAX_2FA_TOKEN_ATTEMPTS) {
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    const attempts = await this.tokenRepo.incrementTotpActionAttempts(userId);
    if (attempts > MAX_2FA_TOKEN_ATTEMPTS) {
      throw new AppError("Too many failed verification attempts. Please try again in 5 minutes.", 429);
    }

    const plainSecret = await decryptTotpSecret(user.two_factor_secret, this.masterKey, user.id);
    const isValid = await verifyTOTP(plainSecret, code);
    if (!isValid) {
      await this.auditLogRepo.log({
        action: "2fa_disable_failed",
        userId,
        email: user.email,
        ip,
        userAgent,
        details: { attempts },
      });
      if (attempts >= MAX_2FA_TOKEN_ATTEMPTS) {
        const newVersion = await this.userRepo.incrementTokenVersion(userId);
        await this.userTokenVersionRepo.syncUserVersion(userId, user.is_locked, newVersion);
        throw new AppError("Too many failed verification attempts. Please sign in again.", 429);
      }
      throw new AppError("Invalid code.", 400);
    }

    const claimedCode = await this.tokenRepo.tryMarkTotpCodeUsed(userId, code, 90);
    if (!claimedCode) {
      throw new AppError("Code has already been used. Please wait for the next authenticator code.", 400);
    }

    await this.tokenRepo.clearTotpActionAttempts(userId);
    await this.userRepo.disableTwoFactor(userId);
    const rotation = await this.rotateVersionAndSession(user, activeSessionId);

    await this.auditLogRepo.log({
      action: "2fa_disabled",
      userId,
      email: user.email,
      ip,
      userAgent,
    });

    return rotation;
  }

  async getTwoFactorSetupSecret(userId: string): Promise<string | null> {
    return await this.tokenRepo.getTwoFactorSetupSecret(userId);
  }

  async saveTwoFactorSetupSecret(userId: string, secret: string): Promise<void> {
    await this.tokenRepo.saveTwoFactorSetupSecret(userId, secret);
  }
}
