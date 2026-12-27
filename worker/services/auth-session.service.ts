import type { Session } from "@shared/schemas/auth";
import { JsonObjectSchema, type JsonObject } from "@shared/types/json";
import type { AppRepository } from "@worker/repositories/app.repository";
import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { SessionRepository } from "@worker/repositories/session.repository";
import type { TokenRepository } from "@worker/repositories/token.repository";
import type { UserTokenVersionRepository } from "@worker/repositories/user-token-version.repository";
import type { UserRepository } from "@worker/repositories/user.repository";
import { AppError } from "@worker/types/errors";
import type { LoginResult, UserRecord } from "@worker/types/models";
import { hashSessionRef } from "@worker/utils/crypto";
import * as v from "valibot";

const MAX_SESSION_AGE_MS = 86400 * 1000;

export interface VerifySessionOptions {
  readonly allowDisabledApp?: boolean;
}

export class AuthSessionService {
  private readonly userRepo: UserRepository;
  private readonly sessionRepo: SessionRepository;
  private readonly tokenRepo: TokenRepository;
  private readonly userTokenVersionRepo: UserTokenVersionRepository;
  private readonly appRepo: AppRepository;
  private readonly auditLogRepo: AuditLogRepository;
  private readonly globalAllowLogins: boolean;

  constructor(
    userRepo: UserRepository,
    sessionRepo: SessionRepository,
    tokenRepo: TokenRepository,
    userTokenVersionRepo: UserTokenVersionRepository,
    appRepo: AppRepository,
    auditLogRepo: AuditLogRepository,
    globalAllowLogins = true,
  ) {
    this.userRepo = userRepo;
    this.sessionRepo = sessionRepo;
    this.tokenRepo = tokenRepo;
    this.userTokenVersionRepo = userTokenVersionRepo;
    this.appRepo = appRepo;
    this.auditLogRepo = auditLogRepo;
    this.globalAllowLogins = globalAllowLogins;
  }

  async createSessionForUser(user: UserRecord, ip: string, userAgent: string): Promise<string> {
    const normalizedUa = userAgent.trim();
    if (!normalizedUa) {
      throw new AppError("Missing User-Agent header.", 400);
    }

    let userMetadata: JsonObject = {};
    if (user.metadata) {
      try {
        const parsed: unknown = JSON.parse(user.metadata);
        const result = v.safeParse(JsonObjectSchema, parsed);
        if (result.success) {
          userMetadata = result.output;
        }
      } catch (error: unknown) {
        if (error instanceof Error) {
          console.error("Failed to parse user metadata:", error.message);
        }
      }
    }

    const sessionId = crypto.randomUUID();
    const session: Session = {
      userId: user.id,
      email: user.email,
      createdAt: Date.now(),
      ip,
      userAgent: normalizedUa,
      tokenVersion: user.token_version,
      data: userMetadata,
    };

    await this.sessionRepo.create(sessionId, session);
    return sessionId;
  }

  async handleSuccessfulAuthentication(
    user: UserRecord,
    appId: string | null,
    ip: string,
    userAgent: string,
    method: string,
  ): Promise<LoginResult> {
    const normalizedUa = userAgent.trim();
    if (!normalizedUa) {
      throw new AppError("Missing User-Agent header.", 400);
    }

    if (user.two_factor_enabled === 1) {
      const token = crypto.randomUUID();
      await this.tokenRepo.saveTwoFactorLoginToken(token, {
        userId: user.id,
        appId,
        ip,
        userAgent: normalizedUa,
        tokenVersion: user.token_version,
      });
      return { requires2FA: true, twoFactorToken: token };
    }

    const sessionId = await this.createSessionForUser(user, ip, normalizedUa);
    const sessionRef = await hashSessionRef(sessionId);
    await this.auditLogRepo.log({
      action: "login_success",
      userId: user.id,
      email: user.email,
      ip,
      userAgent: normalizedUa,
      details: appId ? { appId, sessionRef, method } : { sessionRef, method },
    });
    return { requires2FA: false, sessionId };
  }

  async verifySession(
    sessionId: string,
    requiredAppId?: string | null,
    currentIp?: string,
    currentUserAgent?: string,
    options?: VerifySessionOptions,
  ): Promise<Session> {
    const session = await this.sessionRepo.get(sessionId);
    if (!session) {
      throw new AppError("Session not found", 401);
    }

    if (Date.now() - session.createdAt > MAX_SESSION_AGE_MS) {
      await this.sessionRepo.delete(sessionId);
      throw new AppError("Session expired", 401);
    }

    // Verify user revocation/deletion state BEFORE any D1 audit writes or app-policy checks
    // so deleted/revoked sessions are lazily purged and can never resurrect PII in audit_logs.
    let currentVersion = await this.userTokenVersionRepo.getUserVersion(session.userId);
    if (currentVersion !== null && currentVersion < 0) {
      await this.sessionRepo.delete(sessionId);
      throw new AppError("User not found or locked", 401);
    }

    if (currentVersion === null) {
      const user = await this.userRepo.findById(session.userId);
      if (!user || user.is_locked === 1) {
        await Promise.all([
          this.userTokenVersionRepo.markUserRevoked(session.userId),
          this.sessionRepo.delete(sessionId),
        ]);
        throw new AppError("User not found or locked", 401);
      }
      if (user.email_verified === 0) {
        await this.sessionRepo.delete(sessionId);
        throw new AppError("Email verification is required", 401);
      }
      currentVersion = user.token_version;
      await this.userTokenVersionRepo.setUserVersion(user.id, currentVersion);
    }

    if (session.tokenVersion !== currentVersion) {
      await this.sessionRepo.delete(sessionId);
      throw new AppError("Session expired (Revoked)", 401);
    }

    if (!options?.allowDisabledApp) {
      if (!this.globalAllowLogins) {
        throw new AppError("Logins are currently disabled.", 403);
      }

      if (requiredAppId) {
        const targetApp = await this.appRepo.findById(requiredAppId);
        if (!targetApp || targetApp.allow_logins === 0) {
          throw new AppError("Logins are currently disabled for this application.", 403);
        }
      }
    }

    const normalizedUa = currentUserAgent?.trim() ?? "";
    if (!normalizedUa || session.userAgent !== normalizedUa) {
      const sessionRef = await hashSessionRef(sessionId);
      const shouldLogHijack = await this.tokenRepo.tryAcquireHijackAlertNotice(sessionRef, normalizedUa || "missing");
      if (shouldLogHijack) {
        await this.auditLogRepo.log({
          action: "security_alert_hijack",
          userId: session.userId,
          email: session.email,
          ip: currentIp,
          userAgent: normalizedUa || undefined,
          details: { reason: "user_agent_mismatch", expected: session.userAgent },
        });
      }
      throw new AppError("Session invalid (Client Mismatch)", 401);
    }

    if (currentIp && session.ip !== currentIp) {
      const sessionRef = await hashSessionRef(sessionId);
      const shouldLogIpChange = await this.tokenRepo.tryAcquireIpChangeNotice(sessionRef, currentIp);
      if (shouldLogIpChange) {
        await this.auditLogRepo.log({
          action: "security_notice_ip_changed",
          userId: session.userId,
          email: session.email,
          ip: currentIp,
          userAgent: currentUserAgent,
          details: { sessionRef, sessionIp: session.ip, currentIp },
        });
      }
    }

    return session;
  }

  async logout(sessionId: string): Promise<void> {
    const session = await this.sessionRepo.get(sessionId);
    if (!session) {
      return;
    }

    await this.sessionRepo.delete(sessionId);

    await this.auditLogRepo.log({
      action: "logout",
      userId: session.userId,
      email: session.email,
      ip: session.ip,
    });
  }

  async logoutAll(userId: string, ip: string, userAgent: string): Promise<void> {
    const user = await this.userRepo.findById(userId);
    const newVersion = await this.userRepo.incrementTokenVersion(userId);
    await this.userTokenVersionRepo.syncUserVersion(userId, user?.is_locked ?? 1, newVersion);
    await this.auditLogRepo.log({ action: "logout_all_devices", userId, ip, userAgent });
  }
}
