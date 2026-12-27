import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { LoginAttemptRepository } from "@worker/repositories/login-attempt.repository";
import type { TokenRepository } from "@worker/repositories/token.repository";
import type { UserTokenVersionRepository } from "@worker/repositories/user-token-version.repository";
import type { UserRepository } from "@worker/repositories/user.repository";
import type { EmailService } from "@worker/services/email.service";
import { AppError } from "@worker/types/errors";
import type { UserRecord } from "@worker/types/models";
import { hashPassword, verifyPassword } from "@worker/utils/crypto";

const MAX_PASSWORD_CHANGE_ATTEMPTS = 5;

export class AuthPasswordService {
  private readonly userRepo: UserRepository;
  private readonly tokenRepo: TokenRepository;
  private readonly userTokenVersionRepo: UserTokenVersionRepository;
  private readonly emailService: EmailService;
  private readonly auditLogRepo: AuditLogRepository;
  private readonly loginAttemptRepo: LoginAttemptRepository;
  private readonly hashIterations: number;

  constructor(
    userRepo: UserRepository,
    tokenRepo: TokenRepository,
    userTokenVersionRepo: UserTokenVersionRepository,
    emailService: EmailService,
    auditLogRepo: AuditLogRepository,
    loginAttemptRepo: LoginAttemptRepository,
    hashIterations: number,
  ) {
    this.userRepo = userRepo;
    this.tokenRepo = tokenRepo;
    this.userTokenVersionRepo = userTokenVersionRepo;
    this.emailService = emailService;
    this.auditLogRepo = auditLogRepo;
    this.loginAttemptRepo = loginAttemptRepo;
    this.hashIterations = hashIterations;
  }

  async verifyPasswordSafe(password: string, user: UserRecord | null): Promise<boolean> {
    const dummySalt = "U29tZVJhbmRvbVNhbHQ=";
    const dummyHashPart = "U29tZVJhbmRvbUhhc2g=";
    const dummyHash = `pbkdf2_sha256:${this.hashIterations}:${dummySalt}:${dummyHashPart}`;
    const isRealUserWithPassword = Boolean(user && !user.phash.startsWith("OAUTH:"));
    const targetHash = isRealUserWithPassword && user ? user.phash : dummyHash;
    const isMatch = await verifyPassword(password, targetHash);
    return isRealUserWithPassword && isMatch;
  }

  async requestPasswordReset(email: string, ip: string, userAgent: string): Promise<void> {
    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.userRepo.findByEmail(normalizedEmail);
    const canReset = Boolean(user && !user.phash.startsWith("OAUTH:") && user.is_locked === 0);

    await this.auditLogRepo.log({
      action: "password_reset_requested",
      email: normalizedEmail,
      userId: user?.id ?? null,
      ip,
      userAgent,
      details: { eligible: canReset },
    });

    if (!user || !canReset) {
      return;
    }

    const acquiredCooldown = await this.tokenRepo.tryAcquirePasswordResetCooldown(user.id, 60);
    if (!acquiredCooldown) {
      return;
    }

    const token = crypto.randomUUID();
    await this.tokenRepo.savePasswordResetToken(token, user.id, user.token_version);

    try {
      await this.emailService.sendPasswordResetEmail(user.email, token);
    } catch (error: unknown) {
      await Promise.allSettled([
        this.tokenRepo.releasePasswordResetCooldown(user.id),
        this.tokenRepo.deletePasswordResetToken(token),
      ]);
      throw error;
    }
  }

  async resetPassword(token: string, newPassword: string, ip: string, userAgent: string): Promise<void> {
    const tokenData = await this.tokenRepo.consumeResetToken(token);
    if (!tokenData) {
      await this.auditLogRepo.log({
        action: "password_reset_failed",
        ip,
        userAgent,
        details: { reason: "invalid_token" },
      });
      throw new AppError("Reset link is invalid or has expired.", 400);
    }

    const user = await this.userRepo.findById(tokenData.userId);
    if (!user || user.token_version !== tokenData.tokenVersion) {
      await this.auditLogRepo.log({
        action: "password_reset_failed",
        userId: user?.id ?? null,
        email: user?.email,
        ip,
        userAgent,
        details: { reason: user ? "stale_token" : "user_not_found" },
      });
      throw new AppError("Reset link is invalid or has expired.", 400);
    }

    if (user.phash.startsWith("OAUTH:")) {
      throw new AppError("Password reset is not available for OAuth-only accounts.", 400);
    }

    if (user.is_locked === 1) {
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    const phash = await hashPassword(newPassword, this.hashIterations);
    let newVersion: number;

    // Completing password reset via an email token proves email ownership; require is_locked = 0 atomically
    // so a concurrent admin lock is never overwritten in KV.
    if (user.email_verified === 0) {
      const updatedVersion = await this.userRepo.verifyEmail(user.id, phash, true);
      newVersion = updatedVersion ?? user.token_version + 1;
    } else {
      newVersion = await this.userRepo.updatePassword(user.id, phash, true);
    }

    await this.userTokenVersionRepo.syncUserVersion(user.id, 0, newVersion);
    await this.loginAttemptRepo.clearAttempts(user.email, ip);

    await this.auditLogRepo.log({
      action: "password_reset_success",
      userId: user.id,
      email: user.email,
      ip,
      userAgent,
    });
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    ip: string,
    userAgent: string,
  ): Promise<void> {
    const user = await this.userRepo.findById(userId);
    if (!user) {
      throw new AppError("User not found.", 404);
    }

    if (user.is_locked === 1) {
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    if (user.phash.startsWith("OAUTH:")) {
      throw new AppError("Password cannot be changed for OAuth accounts.", 400);
    }

    const priorAttempts = await this.tokenRepo.getPasswordChangeAttempts(userId);
    if (priorAttempts >= MAX_PASSWORD_CHANGE_ATTEMPTS) {
      throw new AppError("Too many failed password attempts. Please sign in again.", 429);
    }

    // Atomically reserve attempt prior to PBKDF2 to prevent concurrent burst bypass
    const attempts = await this.tokenRepo.incrementPasswordChangeAttempts(userId, 900);
    if (attempts > MAX_PASSWORD_CHANGE_ATTEMPTS) {
      throw new AppError("Too many failed password attempts. Please sign in again.", 429);
    }

    const isPasswordVerified = await this.verifyPasswordSafe(currentPassword, user);
    if (!isPasswordVerified) {
      await this.auditLogRepo.log({
        action: "change_password_failed",
        userId,
        email: user.email,
        ip,
        userAgent,
        details: { reason: "invalid_current_password", attempts },
      });
      if (attempts >= MAX_PASSWORD_CHANGE_ATTEMPTS) {
        const newVersion = await this.userRepo.incrementTokenVersion(userId);
        await this.userTokenVersionRepo.syncUserVersion(userId, user.is_locked, newVersion);
        throw new AppError("Too many failed password attempts. Please sign in again.", 429);
      }
      throw new AppError("Incorrect current password.", 400);
    }

    await this.tokenRepo.clearPasswordChangeAttempts(userId);
    const phash = await hashPassword(newPassword, this.hashIterations);
    const newVersion = await this.userRepo.updatePassword(userId, phash, true);
    await this.userTokenVersionRepo.syncUserVersion(userId, 0, newVersion);

    await this.auditLogRepo.log({
      action: "password_changed",
      userId,
      email: user.email,
      ip,
      userAgent,
    });
  }
}
