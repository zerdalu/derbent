import type { Session } from "@shared/schemas/auth";
import type { AppRepository } from "@worker/repositories/app.repository";
import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { LoginAttemptRepository } from "@worker/repositories/login-attempt.repository";
import type { OAuthIdentityRepository } from "@worker/repositories/oauth-identity.repository";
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
import type {
  LoginResult,
  LoginSuccessResult,
  RegisterResult,
  TwoFactorMutationResult,
  UserRecord,
  VerifyEmailResult,
} from "@worker/types/models";
import { constantTimeEqual, hashPassword, hashToken, needsRehash } from "@worker/utils/crypto";
import { generateUUIDv7 } from "@worker/utils/uuid";

export type { VerifySessionOptions };

const MAX_IP_LOGIN_ATTEMPTS = 5;
const MAX_EMAIL_LOGIN_ATTEMPTS = 15;

function isUniqueConstraintError(error: unknown): boolean {
  return error instanceof Error && /unique constraint/i.test(error.message);
}

export class AuthService {
  private readonly userRepo: UserRepository;
  private readonly oauthIdentityRepo: OAuthIdentityRepository;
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
    oauthIdentityRepo: OAuthIdentityRepository,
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
    this.oauthIdentityRepo = oauthIdentityRepo;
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
      this.passwordService,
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
    if (emailAttempts >= MAX_EMAIL_LOGIN_ATTEMPTS) {
      throw new AppError("Too many failed login attempts for this account. Please try again in 15 minutes.", 429);
    }

    // Reserve attempt counter prior to PBKDF2 verification to prevent concurrent burst bypass
    const reservedCounts = await this.loginAttemptRepo.incrementAttempts(normalizedEmail, ip);
    if (reservedCounts.ipAttempts > MAX_IP_LOGIN_ATTEMPTS) {
      throw new AppError("Too many failed login attempts from this network. Please try again in 15 minutes.", 429);
    }
    if (reservedCounts.emailAttempts > MAX_EMAIL_LOGIN_ATTEMPTS) {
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

    await this.loginAttemptRepo.clearAttempts(normalizedEmail, ip);

    if (user.email_verified === 0) {
      throw new AppError(
        "Email verification is required. Please register again or reset your password to verify your email.",
        403,
        "EMAIL_NOT_VERIFIED",
      );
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
    providerUserId: string,
    appId: string | null,
    ip: string,
    userAgent: string,
    linkUserId: string | null = null,
  ): Promise<LoginResult> {
    const normalizedEmail = email.trim().toLowerCase();
    const normalizedProvider = provider.trim().toLowerCase();
    const normalizedProviderUserId = providerUserId.trim();
    if (!normalizedProviderUserId) {
      throw new AppError("Missing OAuth provider account identifier.", 400);
    }

    await this.assertLoginsAllowed(appId);

    // Explicit provider linking initiated by an already-authenticated user
    if (linkUserId !== null) {
      const linkUser = await this.userRepo.findById(linkUserId);
      if (!linkUser || linkUser.is_locked === 1 || linkUser.email_verified === 0) {
        throw new AppError("Authentication required to link OAuth provider.", 401);
      }

      if (linkUser.two_factor_enabled === 1) {
        throw new AppError(
          "Two-factor verification is required before linking an OAuth provider.",
          403,
          "TWO_FACTOR_REQUIRED",
        );
      }

      const existingIdentity = await this.oauthIdentityRepo.findByProviderUser(
        normalizedProvider,
        normalizedProviderUserId,
      );
      if (existingIdentity && existingIdentity.user_id !== linkUser.id) {
        throw new AppError("This OAuth account is already linked to another user.", 409, "OAUTH_ACCOUNT_CONFLICT");
      }

      const existingProviderBinding = await this.oauthIdentityRepo.findByUserAndProvider(
        linkUser.id,
        normalizedProvider,
      );
      if (existingProviderBinding && existingProviderBinding.provider_user_id !== normalizedProviderUserId) {
        throw new AppError(
          "A different account from this OAuth provider is already linked.",
          409,
          "OAUTH_ACCOUNT_CONFLICT",
        );
      }

      let effectiveLinkUser = linkUser;
      if (!existingIdentity) {
        try {
          await this.oauthIdentityRepo.create({
            provider: normalizedProvider,
            providerUserId: normalizedProviderUserId,
            userId: linkUser.id,
            email: normalizedEmail,
          });
        } catch (error: unknown) {
          if (isUniqueConstraintError(error)) {
            throw new AppError("An account conflict occurred. Please try again.", 409, "OAUTH_ACCOUNT_CONFLICT");
          }
          throw error;
        }
        const newVersion = await this.userRepo.incrementTokenVersion(linkUser.id);
        await this.userTokenVersionRepo.syncUserVersion(linkUser.id, linkUser.is_locked, newVersion);
        effectiveLinkUser = { ...linkUser, token_version: newVersion };
        await this.auditLogRepo.log({
          action: "oauth_provider_linked",
          userId: linkUser.id,
          email: linkUser.email,
          ip,
          userAgent,
          details: { provider: normalizedProvider, oauthEmail: normalizedEmail },
        });
      } else if (existingIdentity.email !== normalizedEmail) {
        await this.oauthIdentityRepo.updateEmail(normalizedProvider, normalizedProviderUserId, normalizedEmail);
      }

      return this.sessionService.handleSuccessfulAuthentication(
        effectiveLinkUser,
        appId,
        ip,
        userAgent,
        `oauth_${normalizedProvider}`,
      );
    }

    // Primary lookup: immutable (provider, provider_user_id) subject binding
    const boundIdentity = await this.oauthIdentityRepo.findByProviderUser(normalizedProvider, normalizedProviderUserId);
    if (boundIdentity) {
      const boundUser = await this.userRepo.findById(boundIdentity.user_id);
      if (!boundUser) {
        throw new AppError("Failed to sync user", 500);
      }

      if (boundUser.is_locked === 1) {
        await this.auditLogRepo.log({
          action: "login_failed_locked",
          userId: boundUser.id,
          email: boundUser.email,
          ip,
          userAgent,
          details: appId ? { appId, method: `oauth_${normalizedProvider}` } : { method: `oauth_${normalizedProvider}` },
        });
        throw new AppError("This account has been locked. Please contact support.", 403);
      }

      if (boundUser.email_verified === 0) {
        await this.auditLogRepo.log({
          action: "login_failed_unverified",
          userId: boundUser.id,
          email: boundUser.email,
          ip,
          userAgent,
          details: appId ? { appId, method: `oauth_${normalizedProvider}` } : { method: `oauth_${normalizedProvider}` },
        });
        throw new AppError("Email verification is required.", 403, "EMAIL_NOT_VERIFIED");
      }

      if (boundIdentity.email !== normalizedEmail) {
        await this.oauthIdentityRepo.updateEmail(normalizedProvider, normalizedProviderUserId, normalizedEmail);
      }

      return this.sessionService.handleSuccessfulAuthentication(
        boundUser,
        appId,
        ip,
        userAgent,
        `oauth_${normalizedProvider}`,
      );
    }

    // No subject binding yet: check if email already exists
    let user = await this.userRepo.findByEmail(normalizedEmail);

    if (!user) {
      await this.assertSignupsAllowed(appId);

      const userId = generateUUIDv7();
      const newUserRecord: Omit<UserRecord, "created_at" | "updated_at"> = {
        id: userId,
        email: normalizedEmail,
        phash: `OAUTH:${normalizedProvider.toUpperCase()}`,
        metadata: JSON.stringify({ provider: normalizedProvider }),
        email_verified: 1,
        token_version: 1,
        two_factor_secret: null,
        two_factor_enabled: 0,
        is_locked: 0,
      };

      try {
        await this.userRepo.executeBatch([
          this.userRepo.prepareCreate(newUserRecord),
          this.oauthIdentityRepo.prepareCreate({
            provider: normalizedProvider,
            providerUserId: normalizedProviderUserId,
            userId,
            email: normalizedEmail,
          }),
        ]);
      } catch (error: unknown) {
        if (isUniqueConstraintError(error)) {
          throw new AppError("An account conflict occurred. Please try signing in again.", 409);
        }
        throw error;
      }

      user = await this.userRepo.findById(userId);
      if (!user) {
        throw new AppError("Failed to sync user", 500);
      }

      return this.sessionService.handleSuccessfulAuthentication(
        user,
        appId,
        ip,
        userAgent,
        `oauth_${normalizedProvider}`,
      );
    }

    if (user.is_locked === 1) {
      await this.auditLogRepo.log({
        action: "login_failed_locked",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: appId ? { appId, method: `oauth_${normalizedProvider}` } : { method: `oauth_${normalizedProvider}` },
      });
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    // Never silently overwrite or auto-link an existing account whose email has been marked unverified
    if (user.email_verified === 0) {
      await this.auditLogRepo.log({
        action: "oauth_auto_link_blocked",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: { provider: normalizedProvider, reason: "email_not_verified" },
      });
      throw new AppError("Email verification is required.", 403, "EMAIL_NOT_VERIFIED");
    }

    // One-time migration backfill ONLY for legacy OAuth-only accounts created by the SAME provider
    // before oauth_identities existed (never auto-link password accounts or cross-provider accounts).
    const expectedSameProviderHash = `OAUTH:${normalizedProvider.toUpperCase()}`;
    if (user.phash === expectedSameProviderHash) {
      const existingForProvider = await this.oauthIdentityRepo.findByUserAndProvider(user.id, normalizedProvider);
      if (!existingForProvider) {
        try {
          await this.oauthIdentityRepo.create({
            provider: normalizedProvider,
            providerUserId: normalizedProviderUserId,
            userId: user.id,
            email: normalizedEmail,
          });
        } catch (error: unknown) {
          if (isUniqueConstraintError(error)) {
            throw new AppError("An account conflict occurred. Please try signing in again.", 409);
          }
          throw error;
        }
        return this.sessionService.handleSuccessfulAuthentication(
          user,
          appId,
          ip,
          userAgent,
          `oauth_${normalizedProvider}`,
        );
      }

      await this.auditLogRepo.log({
        action: "oauth_identity_conflict",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: { provider: normalizedProvider },
      });
      throw new AppError("An account conflict occurred. Please sign in with your original account.", 409);
    }

    // Refuse silent email-only auto-linking into existing password or different-provider accounts
    await this.auditLogRepo.log({
      action: "oauth_auto_link_blocked",
      userId: user.id,
      email: user.email,
      ip,
      userAgent,
      details: { provider: normalizedProvider },
    });
    throw new AppError(
      "An account with this email already exists. Please sign in with your password or original sign-in method.",
      409,
      "OAUTH_ACCOUNT_CONFLICT",
    );
  }

  async register(
    email: string,
    password: string,
    appId: string | null,
    redirect: string,
    ip: string,
    userAgent: string,
  ): Promise<RegisterResult> {
    const normalizedEmail = email.trim().toLowerCase();
    await this.assertSignupsAllowed(appId);

    // Derive password hash upfront to equalize timing across existing and new email addresses
    const phash = await hashPassword(password, this.hashIterations);
    const existingUser = await this.userRepo.findByEmail(normalizedEmail);

    if (existingUser && (existingUser.email_verified === 1 || existingUser.is_locked === 1)) {
      const reason = existingUser.is_locked === 1 ? "account_locked" : "already_verified";
      await this.auditLogRepo.log({
        action: "register_conflict_ignored",
        userId: existingUser.id,
        email: normalizedEmail,
        ip,
        userAgent,
        details: appId ? { appId, reason } : { reason },
      });
      return { browserNonce: null };
    }

    const acquiredCooldown = await this.tokenRepo.tryAcquireVerificationEmailCooldown(normalizedEmail, 60);
    if (!acquiredCooldown) {
      return { browserNonce: null };
    }

    const token = crypto.randomUUID();
    const browserNonce = crypto.randomUUID();
    const browserNonceHash = await hashToken(browserNonce);

    if (existingUser) {
      // Legacy unverified row: keep existing password untouched and require same-browser nonce or fresh password
      await this.tokenRepo.saveLegacyEmailVerificationToken(
        token,
        existingUser.id,
        existingUser.token_version,
        900,
        phash,
        browserNonceHash,
      );
    } else {
      // Store pending registration exclusively in auth_tokens so no unverified users row can be squatted
      await this.tokenRepo.savePendingRegistrationToken(token, normalizedEmail, phash, browserNonceHash, appId, 900);
    }

    try {
      await this.emailService.sendVerificationEmail(normalizedEmail, token, appId ?? undefined, redirect);
    } catch (error: unknown) {
      await Promise.allSettled([
        this.tokenRepo.releaseVerificationEmailCooldown(normalizedEmail),
        this.tokenRepo.deleteEmailVerificationToken(token),
      ]);
      throw error;
    }

    await this.auditLogRepo.log({
      action: "register",
      userId: existingUser?.id ?? null,
      email: normalizedEmail,
      ip,
      userAgent,
      details: existingUser
        ? appId
          ? { appId, pendingVerification: true, legacyUnverified: true }
          : { pendingVerification: true, legacyUnverified: true }
        : appId
          ? { appId, pendingVerification: true }
          : { pendingVerification: true },
    });

    return { browserNonce };
  }

  async verifyEmailToken(
    token: string,
    browserNonce: string | undefined,
    newPassword: string | undefined,
    ip: string,
    userAgent: string,
  ): Promise<VerifyEmailResult> {
    const tokenData = await this.tokenRepo.getVerifyTokenData(token);
    if (!tokenData) {
      await this.auditLogRepo.log({
        action: "verify_email_failed",
        ip,
        userAgent,
        details: { reason: "invalid_token" },
      });
      throw new AppError("Verification link is invalid or has expired.", 400);
    }

    // Re-check signup availability before consuming a pending registration token
    if (tokenData.kind === "pending_registration") {
      await this.assertSignupsAllowed(tokenData.appId);
    }

    const hasExpectedNonce = Boolean(tokenData.browserNonceHash);
    const isSameBrowser =
      Boolean(browserNonce && tokenData.browserNonceHash) &&
      (await constantTimeEqual(await hashToken(browserNonce ?? ""), tokenData.browserNonceHash ?? ""));

    // If the link is opened in a different browser (or was initiated by a third party), refuse to
    // activate the password submitted during registration and require the email owner to choose a password.
    if ((!hasExpectedNonce || !isSameBrowser) && !newPassword) {
      return { status: "password_required" };
    }

    const consumed = await this.tokenRepo.consumeVerifyToken(token);
    if (!consumed) {
      await this.auditLogRepo.log({
        action: "verify_email_failed",
        ip,
        userAgent,
        details: { reason: "invalid_token" },
      });
      throw new AppError("Verification link is invalid or has expired.", 400);
    }

    const chosenPhash = newPassword !== undefined ? await hashPassword(newPassword, this.hashIterations) : undefined;

    if (consumed.kind === "pending_registration") {
      const finalPhash = isSameBrowser && newPassword === undefined ? consumed.phash : chosenPhash;
      if (!finalPhash) {
        throw new AppError("Password is required to complete email verification.", 400);
      }

      const existing = await this.userRepo.findByEmail(consumed.email);
      if (existing) {
        if (existing.is_locked === 1) {
          throw new AppError("This account has been locked. Please contact support.", 403);
        }
        if (existing.email_verified === 1) {
          await this.auditLogRepo.log({
            action: "verify_email_failed",
            userId: existing.id,
            email: existing.email,
            ip,
            userAgent,
            details: { reason: "already_verified" },
          });
          throw new AppError("Verification link is invalid or has expired.", 400);
        }

        const newVersion = await this.userRepo.verifyEmail(existing.id, finalPhash, true);
        if (newVersion !== null) {
          await this.userTokenVersionRepo.syncUserVersion(existing.id, 0, newVersion);
        }
        await this.auditLogRepo.log({
          action: "email_verified",
          userId: existing.id,
          email: existing.email,
          ip,
          userAgent,
        });
        return { status: "verified" };
      }

      const userId = generateUUIDv7();
      try {
        await this.userRepo.create({
          id: userId,
          email: consumed.email,
          phash: finalPhash,
          metadata: "{}",
          email_verified: 1,
          token_version: 1,
          two_factor_secret: null,
          two_factor_enabled: 0,
          is_locked: 0,
        });
      } catch (error: unknown) {
        if (isUniqueConstraintError(error)) {
          throw new AppError("Verification link is invalid or has expired.", 400);
        }
        throw error;
      }

      await this.auditLogRepo.log({
        action: "email_verified",
        userId,
        email: consumed.email,
        ip,
        userAgent,
      });
      return { status: "verified" };
    }

    // Legacy unverified users row path
    const user = await this.userRepo.findById(consumed.userId);
    if (!user || user.token_version !== consumed.tokenVersion) {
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

    if (user.is_locked === 1) {
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    const legacyFinalPhash = isSameBrowser && newPassword === undefined ? consumed.pendingPhash : chosenPhash;
    const newVersion = await this.userRepo.verifyEmail(user.id, legacyFinalPhash, true);
    if (newVersion !== null) {
      await this.userTokenVersionRepo.syncUserVersion(user.id, 0, newVersion);
    }

    await this.auditLogRepo.log({
      action: "email_verified",
      userId: user.id,
      email: user.email,
      ip,
      userAgent,
    });
    return { status: "verified" };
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

  previewMagicLink(token: string): Promise<{ readonly maskedEmail: string }> {
    return this.magicLinkService.previewMagicLink(token);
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
    currentPassword?: string,
    ip?: string,
    userAgent?: string,
    activeSessionId?: string,
    sessionCreatedAt?: number,
  ): Promise<TwoFactorMutationResult> {
    return this.twoFactorService.enableTwoFactor(
      userId,
      code,
      currentPassword,
      ip,
      userAgent,
      activeSessionId,
      sessionCreatedAt,
    );
  }

  disableTwoFactor(
    userId: string,
    code: string,
    currentPassword?: string,
    ip?: string,
    userAgent?: string,
    activeSessionId?: string,
    sessionCreatedAt?: number,
  ): Promise<TwoFactorMutationResult> {
    return this.twoFactorService.disableTwoFactor(
      userId,
      code,
      currentPassword,
      ip,
      userAgent,
      activeSessionId,
      sessionCreatedAt,
    );
  }

  getTwoFactorSetupSecret(userId: string): Promise<string | null> {
    return this.twoFactorService.getTwoFactorSetupSecret(userId);
  }

  saveTwoFactorSetupSecret(userId: string, secret: string): Promise<void> {
    return this.twoFactorService.saveTwoFactorSetupSecret(userId, secret);
  }
}
