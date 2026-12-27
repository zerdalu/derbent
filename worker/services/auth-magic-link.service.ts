import type { AppRepository } from "@worker/repositories/app.repository";
import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { TokenRepository } from "@worker/repositories/token.repository";
import type { UserRepository } from "@worker/repositories/user.repository";
import type { AuthSessionService } from "@worker/services/auth-session.service";
import type { EmailService } from "@worker/services/email.service";
import { AppError } from "@worker/types/errors";
import type { LoginResult } from "@worker/types/models";

function maskEmailAddress(email: string): string {
  const atIndex = email.indexOf("@");
  if (atIndex <= 0) {
    return "***";
  }

  const localPart = email.slice(0, atIndex);
  const domainPart = email.slice(atIndex + 1);
  if (localPart.length <= 2) {
    return `${localPart[0] ?? "*"}***@${domainPart}`;
  }

  return `${localPart[0] ?? "*"}***${localPart[localPart.length - 1] ?? "*"}@${domainPart}`;
}

export class AuthMagicLinkService {
  private readonly userRepo: UserRepository;
  private readonly tokenRepo: TokenRepository;
  private readonly appRepo: AppRepository;
  private readonly emailService: EmailService;
  private readonly auditLogRepo: AuditLogRepository;
  private readonly sessionService: AuthSessionService;
  private readonly globalAllowLogins: boolean;

  constructor(
    userRepo: UserRepository,
    tokenRepo: TokenRepository,
    appRepo: AppRepository,
    emailService: EmailService,
    auditLogRepo: AuditLogRepository,
    sessionService: AuthSessionService,
    globalAllowLogins = true,
  ) {
    this.userRepo = userRepo;
    this.tokenRepo = tokenRepo;
    this.appRepo = appRepo;
    this.emailService = emailService;
    this.auditLogRepo = auditLogRepo;
    this.sessionService = sessionService;
    this.globalAllowLogins = globalAllowLogins;
  }

  async requestMagicLink(
    email: string,
    appId: string | null,
    redirect: string,
    ip: string,
    userAgent: string,
  ): Promise<void> {
    const normalizedEmail = email.trim().toLowerCase();
    if (!this.globalAllowLogins) {
      throw new AppError("Logins are currently disabled.", 403);
    }

    let targetLabel: string | undefined;
    if (appId) {
      const appRecord = await this.appRepo.findById(appId);
      if (!appRecord || appRecord.allow_logins === 0) {
        throw new AppError("Logins are currently disabled for this application.", 403);
      }
      targetLabel = appRecord.name;
    }

    const user = await this.userRepo.findByEmail(normalizedEmail);
    const canSend = Boolean(user && user.is_locked === 0 && user.email_verified === 1);

    await this.auditLogRepo.log({
      action: "magic_link_requested",
      email: normalizedEmail,
      userId: user?.id ?? null,
      ip,
      userAgent,
      details: appId ? { appId, eligible: canSend } : { eligible: canSend },
    });

    if (!user || !canSend) {
      return;
    }

    const acquiredCooldown = await this.tokenRepo.tryAcquireMagicLinkCooldown(user.id, 60);
    if (!acquiredCooldown) {
      return;
    }

    const token = crypto.randomUUID();
    await this.tokenRepo.saveMagicLinkToken(token, user.id, user.token_version);

    try {
      await this.emailService.sendMagicLinkEmail(user.email, token, redirect, appId ?? undefined, targetLabel);
    } catch (error: unknown) {
      await Promise.allSettled([
        this.tokenRepo.releaseMagicLinkCooldown(user.id),
        this.tokenRepo.deleteMagicLinkToken(token),
      ]);
      throw error;
    }
  }

  async previewMagicLink(token: string): Promise<{ readonly maskedEmail: string }> {
    if (!this.globalAllowLogins) {
      throw new AppError("Logins are currently disabled.", 403);
    }

    const tokenData = await this.tokenRepo.getMagicLinkTokenData(token);
    if (!tokenData) {
      throw new AppError("Magic link is invalid or has expired.", 400);
    }

    const user = await this.userRepo.findById(tokenData.userId);
    if (!user || user.token_version !== tokenData.tokenVersion || user.is_locked === 1 || user.email_verified === 0) {
      throw new AppError("Magic link is invalid or has expired.", 400);
    }

    return { maskedEmail: maskEmailAddress(user.email) };
  }

  async verifyMagicLink(
    token: string,
    requiredAppId: string | null,
    ip: string,
    userAgent: string,
  ): Promise<LoginResult> {
    if (!this.globalAllowLogins) {
      throw new AppError("Logins are currently disabled.", 403);
    }

    if (requiredAppId) {
      const appRecord = await this.appRepo.findById(requiredAppId);
      if (!appRecord || appRecord.allow_logins === 0) {
        throw new AppError("Logins are currently disabled for this application.", 403);
      }
    }

    const tokenData = await this.tokenRepo.consumeMagicLinkToken(token);
    if (!tokenData) {
      await this.auditLogRepo.log({
        action: "magic_link_failed",
        ip,
        userAgent,
        details: { reason: "invalid_token" },
      });
      throw new AppError("Magic link is invalid or has expired.", 400);
    }

    const user = await this.userRepo.findById(tokenData.userId);
    if (!user || user.token_version !== tokenData.tokenVersion) {
      await this.auditLogRepo.log({
        action: "magic_link_failed",
        userId: user?.id ?? null,
        email: user?.email,
        ip,
        userAgent,
        details: { reason: user ? "stale_token" : "user_not_found" },
      });
      throw new AppError("Magic link is invalid or has expired.", 400);
    }

    if (user.is_locked === 1) {
      await this.auditLogRepo.log({
        action: "login_failed_locked",
        userId: user.id,
        email: user.email,
        ip,
        userAgent,
        details: requiredAppId ? { appId: requiredAppId, method: "magic_link" } : { method: "magic_link" },
      });
      throw new AppError("This account has been locked. Please contact support.", 403);
    }

    if (user.email_verified === 0) {
      throw new AppError("Email verification is required.", 403, "EMAIL_NOT_VERIFIED");
    }

    return this.sessionService.handleSuccessfulAuthentication(user, requiredAppId, ip, userAgent, "magic_link");
  }
}
