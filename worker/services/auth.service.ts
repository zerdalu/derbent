import type { Session } from "@shared/schemas/auth";
import type { AppRepository } from "@worker/repositories/app.repository";
import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { LoginAttemptRepository } from "@worker/repositories/login-attempt.repository";
import type { SessionRepository } from "@worker/repositories/session.repository";
import type { TokenRepository } from "@worker/repositories/token.repository";
import type { UserTokenVersionRepository } from "@worker/repositories/user-token-version.repository";
import type { UserRepository } from "@worker/repositories/user.repository";
import { AuthMagicLinkService } from "@worker/services/auth-magic-link.service";
import { AuthPasswordService } from "@worker/services/auth-password.service";
import { AuthSessionService, type VerifySessionOptions } from "@worker/services/auth-session.service";
import { AuthTwoFactorService } from "@worker/services/auth-two-factor.service";
import type { EmailService } from "@worker/services/email.service";
import { AppError } from "@worker/types/errors";
import type { LoginResult, LoginSuccessResult, UserRecord } from "@worker/types/models";
import { hashPassword, needsRehash } from "@worker/utils/crypto";
import { generateUUIDv7 } from "@worker/utils/uuid";

export type { VerifySessionOptions };

const MAX_IP_LOGIN_ATTEMPTS = 5;
const MAX_EMAIL_LOGIN_ATTEMPTS = 15;

function isUniqueConstraintError(error: unknown): boolean {
  return error instanceof Error && /unique constraint/i.test(error.message);
}

export class AuthService {
  private readonly userRepo: UserRepository;
  private readonly tokenRepo: TokenRepository;
  private readonly userTokenVersionRepo: UserTokenVersionRepository;
  private readonly appRepo: AppRepository;
  private readonly emailService: EmailService;
  private readonly auditLogRepo: AuditLogRepository;
  private readonly loginAttemptRepo: LoginAttemptRepository;
  private readonly hashIterations: number;
  private readonly globalAllowLogins: boolean;
  private readonly globalAllowSignups: boolean;
  private readonly sessionService: AuthSessionService;
  private readonly passwordService: AuthPasswordService;
  private readonly twoFactorService: AuthTwoFactorService;
  private readonly magicLinkService: AuthMagicLinkService;

  constructor(
    userRepo: UserRepository,
    sessionRepo: SessionRepository,
    tokenRepo: TokenRepository,
    userTokenVersionRepo: UserTokenVersionRepository,
    appRepo: AppRepository,
    emailService: EmailService,
    auditLogRepo: AuditLogRepository,
    loginAttemptRepo: LoginAttemptRepository,
    hashIterations: number,
    masterKey?: string,
    globalAllowLogins = true,
    globalAllowSignups = true,
  ) {
    this.userRepo = userRepo;
    this.tokenRepo = tokenRepo;
    this.userTokenVersionRepo = userTokenVersionRepo;
    this.appRepo = appRepo;
    this.emailService = emailService;
    this.auditLogRepo = auditLogRepo;
    this.loginAttemptRepo = loginAttemptRepo;
    this.hashIterations = hashIterations;
    this.globalAllowLogins = globalAllowLogins;
    this.globalAllowSignups = globalAllowSignups;

    this.sessionService = new AuthSessionService(
      userRepo,
      sessionRepo,
      tokenRepo,
      userTokenVersionRepo,
      appRepo,
      auditLogRepo,
      globalAllowLogins,
    );
    this.passwordService = new AuthPasswordService(
      userRepo,
      tokenRepo,
      userTokenVersionRepo,
      emailService,
      auditLogRepo,
      loginAttemptRepo,
      hashIterations,
    );
    this.twoFactorService = new AuthTwoFactorService(
      userRepo,
      tokenRepo,
      userTokenVersionRepo,
      appRepo,
      auditLogRepo,
      this.sessionService,
      sessionRepo,
      masterKey,
      globalAllowLogins,
    );
    this.magicLinkService = new AuthMagicLinkService(
      userRepo,
      tokenRepo,
      appRepo,
      emailService,
      auditLogRepo,
      this.sessionService,
      globalAllowLogins,
    );
  }

  private async assertLoginsAllowed(appId: string | null): Promise<void> {
    if (!this.globalAllowLogins) {
      throw new AppError("Logins are currently disabled.", 403);
    }

    if (appId) {
      const appRecord = await this.appRepo.findById(appId);
      if (!appRecord || appRecord.allow_logins === 0) {
        throw new AppError("Logins are currently disabled for this application.", 403);
      }
    }
  }

  private async assertSignupsAllowed(appId: string | null): Promise<void> {
    if (!this.globalAllowSignups) {
      throw new AppError("Registrations are currently closed.", 403);
    }

    if (appId) {
      const appRecord = await this.appRepo.findById(appId);
      if (!appRecord || appRecord.allow_signups === 0) {
        throw new AppError("Registrations are currently closed for this application.", 403);
      }
    }
  }

  async getUser(userId: string): Promise<UserRecord | null> {
    return await this.userRepo.findById(userId);
  }

  async login(
    email: string,
    password: string,
    appId: string | null,
    ip: string,
    userAgent: string,
  ): Promise<LoginResult> {
    const normalizedEmail = email.trim().toLowerCase();
    await this.assertLoginsAllowed(appId);

    const { ipAttempts, emailAttempts } = await this.loginAttemptRepo.getAttemptCounts(normalizedEmail, ip);
    if (ipAttempts >= MAX_IP_LOGIN_ATTEMPTS) {
      throw new AppError("Too many failed login attempts from this network. Please try again in 15 minutes.", 429);
    }
    if (emailAttempts >= MAX_EMAIL_LOGIN_ATTEMPTS && ipAttempts > 0) {
      throw new AppError("Too many failed login attempts for this account. Please try again in 15 minutes.", 429);
    }

    // Reserve attempt counter prior to PBKDF2 verification to prevent concurrent burst bypass
    const reservedCounts = await this.loginAttemptRepo.incrementAttempts(normalizedEmail, ip);
    if (reservedCounts.ipAttempts > MAX_IP_LOGIN_ATTEMPTS) {
      throw new AppError("Too many failed login attempts from this network. Please try again in 15 minutes.", 429);
    }
    if (reservedCounts.emailAttempts > MAX_EMAIL_LOGIN_ATTEMPTS && reservedCounts.ipAttempts > 1) {
      throw new AppError("Too many failed login attempts for this account. Please try again in 15 minutes.", 429);
    }

    const user = await this.userRepo.findByEmail(normalizedEmail);
    const isPasswordVerified = await this.passwordService.verifyPasswordSafe(password, user);

    if (!user || !isPasswordVerified) {
      await this.auditLogRepo.log({
        action: "login_failed",
        email: normalizedEmail,
        ip,
        userAgent,
        details: appId ? { reason: "invalid_credentials", appId } : { reason: "invalid_credentials" },
      });

      if (
        reservedCounts.ipAttempts === MAX_IP_LOGIN_ATTEMPTS ||
        reservedCounts.emailAttempts === MAX_EMAIL_LOGIN_ATTEMPTS
      ) {
        await this.auditLogRepo.log({
          action: "login_locked_out",
          email: normalizedEmail,
          ip,
          userAgent,
          details: { attempts: reservedCounts.ipAttempts, emailAttempts: reservedCounts.emailAttempts },
        });
      }

      throw new AppError("Invalid email or password", 401);
    }

    if (user.is_locked === 1) {
      await this.auditLogRepo.log({
        action: "login_failed_locked",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: appId ? { appId } : undefined,
      });
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    if (reservedCounts.emailAttempts >= MAX_EMAIL_LOGIN_ATTEMPTS) {
      await this.loginAttemptRepo.clearIpAttempts(normalizedEmail, ip);
    } else {
      await this.loginAttemptRepo.clearAttempts(normalizedEmail, ip);
    }

    if (user.email_verified === 0) {
      throw new AppError("Email verification is required.", 403, "EMAIL_NOT_VERIFIED");
    }

    if (!user.phash.startsWith("OAUTH:") && needsRehash(user.phash, this.hashIterations)) {
      try {
        const newHash = await hashPassword(password, this.hashIterations);
        await this.userRepo.updatePasswordHash(user.id, newHash);
      } catch (error: unknown) {
        if (error instanceof Error) {
          console.error("[AuthService] Failed to upgrade password hash:", error.message);
        }
      }
    }

    return this.sessionService.handleSuccessfulAuthentication(user, appId, ip, userAgent, "password");
  }

  async loginWithOAuth(
    email: string,
    provider: string,
    appId: string | null,
    ip: string,
    userAgent: string,
  ): Promise<LoginResult> {
    const normalizedEmail = email.trim().toLowerCase();
    await this.assertLoginsAllowed(appId);

    let user = await this.userRepo.findByEmail(normalizedEmail);

    if (!user) {
      await this.assertSignupsAllowed(appId);

      const userId = generateUUIDv7();
      try {
        await this.userRepo.create({
          id: userId,
          email: normalizedEmail,
          phash: `OAUTH:${provider.toUpperCase()}`,
          metadata: JSON.stringify({ provider }),
          email_verified: 1,
          token_version: 1,
          two_factor_secret: null,
          two_factor_enabled: 0,
          is_locked: 0,
        });
      } catch (error: unknown) {
        if (isUniqueConstraintError(error)) {
          throw new AppError("An account conflict occurred. Please try signing in again.", 409);
        }
        throw error;
      }
      user = await this.userRepo.findById(userId);
    }

    if (!user) {
      throw new AppError("Failed to sync user", 500);
    }

    if (user.is_locked === 1) {
      await this.auditLogRepo.log({
        action: "login_failed_locked",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: appId ? { appId, method: `oauth_${provider}` } : { method: `oauth_${provider}` },
      });
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    // If an unverified password registration existed for this email, replace the untrusted password hash atomically
    if (user.email_verified === 0) {
      const newVersion = await this.userRepo.verifyEmail(user.id, `OAUTH:${provider.toUpperCase()}`);
      if (newVersion !== null) {
        await this.userTokenVersionRepo.setUserVersion(user.id, newVersion);
      }
      const refreshedUser = await this.userRepo.findById(user.id);
      if (!refreshedUser) {
        throw new AppError("Failed to sync user", 500);
      }
      user = refreshedUser;
    }

    return this.sessionService.handleSuccessfulAuthentication(user, appId, ip, userAgent, `oauth_${provider}`);
  }

  async register(
    email: string,
    password: string,
    appId: string | null,
    redirect: string,
    ip: string,
    userAgent: string,
  ): Promise<void> {
    const normalizedEmail = email.trim().toLowerCase();
    await this.assertSignupsAllowed(appId);

    // Derive password hash upfront to equalize timing across existing and new email addresses
    const phash = await hashPassword(password, this.hashIterations);
    const existingUser = await this.userRepo.findByEmail(normalizedEmail);

    if (existingUser) {
      if (existingUser.email_verified === 1 || existingUser.is_locked === 1) {
        const reason = existingUser.is_locked === 1 ? "account_locked" : "already_verified";
        await this.auditLogRepo.log({
          action: "register_conflict_ignored",
          userId: existingUser.id,
          email: normalizedEmail,
          ip,
          userAgent,
          details: appId ? { appId, reason } : { reason },
        });
        return;
      }

      const acquiredCooldown = await this.tokenRepo.tryAcquireVerificationEmailCooldown(existingUser.id, 60);
      if (!acquiredCooldown) {
        return;
      }

      // Bind the new password hash to the verification token rather than overwriting users.phash prior to email confirmation
      const token = crypto.randomUUID();
      await this.tokenRepo.saveEmailVerificationToken(token, existingUser.id, existingUser.token_version, 900, phash);

      try {
        await this.emailService.sendVerificationEmail(normalizedEmail, token, appId ?? undefined, redirect);
      } catch (error: unknown) {
        await Promise.allSettled([
          this.tokenRepo.releaseVerificationEmailCooldown(existingUser.id),
          this.tokenRepo.deleteEmailVerificationToken(token),
        ]);
        throw error;
      }

      await this.auditLogRepo.log({
        action: "register",
        userId: existingUser.id,
        email: normalizedEmail,
        ip,
        userAgent,
        details: appId ? { appId, overwrittenUnverified: true } : { overwrittenUnverified: true },
      });
      return;
    }

    const userId = generateUUIDv7();

    try {
      await this.userRepo.create({
        id: userId,
        email: normalizedEmail,
        phash,
        metadata: "{}",
        email_verified: 0,
        token_version: 1,
        two_factor_secret: null,
        two_factor_enabled: 0,
        is_locked: 0,
      });
    } catch (error: unknown) {
      if (isUniqueConstraintError(error)) {
        return;
      }
      throw error;
    }

    const acquiredCooldown = await this.tokenRepo.tryAcquireVerificationEmailCooldown(userId, 60);
    if (!acquiredCooldown) {
      return;
    }

    const token = crypto.randomUUID();
    await this.tokenRepo.saveEmailVerificationToken(token, userId, 1);

    try {
      await this.emailService.sendVerificationEmail(normalizedEmail, token, appId ?? undefined, redirect);
    } catch (error: unknown) {
      await Promise.allSettled([
        this.tokenRepo.releaseVerificationEmailCooldown(userId),
        this.tokenRepo.deleteEmailVerificationToken(token),
        this.userRepo.delete(userId),
      ]);
      throw error;
    }

    await this.auditLogRepo.log({
      action: "register",
      userId,
      email: normalizedEmail,
      ip,
      userAgent,
      details: appId ? { appId } : undefined,
    });
  }

  async requestNewVerification(
    email: string,
    appId: string | null,
    redirect: string,
    ip: string,
    userAgent: string,
  ): Promise<void> {
    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.userRepo.findByEmail(normalizedEmail);
    if (!user || user.email_verified === 1) {
      return;
    }

    const acquiredCooldown = await this.tokenRepo.tryAcquireVerificationEmailCooldown(user.id, 60);
    if (!acquiredCooldown) {
      return;
    }

    const token = crypto.randomUUID();
    await this.tokenRepo.saveEmailVerificationToken(token, user.id, user.token_version);

    try {
      await this.emailService.sendVerificationEmail(user.email, token, appId ?? undefined, redirect);
    } catch (error: unknown) {
      await Promise.allSettled([
        this.tokenRepo.releaseVerificationEmailCooldown(user.id),
        this.tokenRepo.deleteEmailVerificationToken(token),
      ]);
      throw error;
    }

    await this.auditLogRepo.log({
      action: "verification_email_requested",
      userId: user.id,
      email: user.email,
      ip,
      userAgent,
    });
  }

  async verifyEmailToken(token: string, ip: string, userAgent: string): Promise<void> {
    const tokenData = await this.tokenRepo.consumeVerifyToken(token);
    if (!tokenData) {
      await this.auditLogRepo.log({
        action: "verify_email_failed",
        ip,
        userAgent,
        details: { reason: "invalid_token" },
      });
      throw new AppError("Verification link is invalid or has expired.", 400);
    }

    const user = await this.userRepo.findById(tokenData.userId);
    if (!user || user.token_version !== tokenData.tokenVersion) {
      await this.auditLogRepo.log({
        action: "verify_email_failed",
        userId: user?.id ?? null,
        email: user?.email,
        ip,
        userAgent,
        details: { reason: user ? "stale_token" : "user_not_found" },
      });
      throw new AppError("Verification link is invalid or has expired.", 400);
    }

    const newVersion = await this.userRepo.verifyEmail(user.id, tokenData.pendingPhash);
    if (newVersion !== null) {
      await this.userTokenVersionRepo.setUserVersion(user.id, newVersion);
    }

    await this.auditLogRepo.log({
      action: "email_verified",
      userId: user.id,
      email: user.email,
      ip,
      userAgent,
    });
  }

  verifySession(
    sessionId: string,
    requiredAppId?: string | null,
    currentIp?: string,
    currentUserAgent?: string,
    options?: VerifySessionOptions,
  ): Promise<Session> {
    return this.sessionService.verifySession(sessionId, requiredAppId, currentIp, currentUserAgent, options);
  }

  logout(sessionId: string): Promise<void> {
    return this.sessionService.logout(sessionId);
  }

  logoutAll(userId: string, ip: string, userAgent: string): Promise<void> {
    return this.sessionService.logoutAll(userId, ip, userAgent);
  }

  requestPasswordReset(email: string, ip: string, userAgent: string): Promise<void> {
    return this.passwordService.requestPasswordReset(email, ip, userAgent);
  }

  resetPassword(token: string, newPassword: string, ip: string, userAgent: string): Promise<void> {
    return this.passwordService.resetPassword(token, newPassword, ip, userAgent);
  }

  changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    ip: string,
    userAgent: string,
  ): Promise<void> {
    return this.passwordService.changePassword(userId, currentPassword, newPassword, ip, userAgent);
  }

  requestMagicLink(
    email: string,
    appId: string | null,
    redirect: string,
    ip: string,
    userAgent: string,
  ): Promise<void> {
    return this.magicLinkService.requestMagicLink(email, appId, redirect, ip, userAgent);
  }

  verifyMagicLink(token: string, requiredAppId: string | null, ip: string, userAgent: string): Promise<LoginResult> {
    return this.magicLinkService.verifyMagicLink(token, requiredAppId, ip, userAgent);
  }

  verifyTwoFactorLogin(
    token: string,
    code: string,
    ip: string,
    userAgent: string,
    expectedAppId?: string | null,
  ): Promise<LoginSuccessResult> {
    return this.twoFactorService.verifyTwoFactorLogin(token, code, ip, userAgent, expectedAppId);
  }

  enableTwoFactor(
    userId: string,
    code: string,
    ip?: string,
    userAgent?: string,
    activeSessionId?: string,
  ): Promise<void> {
    return this.twoFactorService.enableTwoFactor(userId, code, ip, userAgent, activeSessionId);
  }

  disableTwoFactor(
    userId: string,
    code: string,
    ip?: string,
    userAgent?: string,
    activeSessionId?: string,
  ): Promise<void> {
    return this.twoFactorService.disableTwoFactor(userId, code, ip, userAgent, activeSessionId);
  }

  getTwoFactorSetupSecret(userId: string): Promise<string | null> {
    return this.twoFactorService.getTwoFactorSetupSecret(userId);
  }

  saveTwoFactorSetupSecret(userId: string, secret: string): Promise<void> {
    return this.twoFactorService.saveTwoFactorSetupSecret(userId, secret);
  }
}
