import type { ApiResponse } from "@shared/types/api-response";
import { isConfigFlagEnabled } from "@worker/middleware/config.middleware";
import { AppRepository } from "@worker/repositories/app.repository";
import { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import { LoginAttemptRepository } from "@worker/repositories/login-attempt.repository";
import { OAuthIdentityRepository } from "@worker/repositories/oauth-identity.repository";
import { SessionRepository } from "@worker/repositories/session.repository";
import { SettingsRepository } from "@worker/repositories/settings.repository";
import { TokenRepository } from "@worker/repositories/token.repository";
import { UserTokenVersionRepository } from "@worker/repositories/user-token-version.repository";
import { UserRepository } from "@worker/repositories/user.repository";
import { AdminService } from "@worker/services/admin.service";
import { AuthService } from "@worker/services/auth.service";
import { EmailService } from "@worker/services/email.service";
import { AppError } from "@worker/types/errors";
import type { HonoEnv } from "@worker/types/hono-env";
import type { AdminActorContext, AppRecord, DerbentConfig } from "@worker/types/models";
import {
  buildCookieOptions,
  buildHostCookieOptions,
  parseCookieHeaderAll,
  SESSION_COOKIE_NAME,
} from "@worker/utils/cookie";
import { Logger } from "@worker/utils/logger";
import { sanitizeRedirect } from "@worker/utils/url";
import type { Context } from "hono";
import { deleteCookie } from "hono/cookie";

const MAX_PBKDF2_ITERATIONS = 100000;
const MIN_PBKDF2_ITERATIONS = 100000;

export const DEFAULT_AUTH_JSON_MAX_BYTES = 16 * 1024;
export const DEFAULT_ADMIN_JSON_MAX_BYTES = 64 * 1024;

export interface RuntimeServices {
  readonly config: DerbentConfig;
  readonly logger: Logger;
  readonly userRepo: UserRepository;
  readonly oauthIdentityRepo: OAuthIdentityRepository;
  readonly sessionRepo: SessionRepository;
  readonly tokenRepo: TokenRepository;
  readonly userTokenVersionRepo: UserTokenVersionRepository;
  readonly auditLogRepo: AuditLogRepository;
  readonly loginAttemptRepo: LoginAttemptRepository;
  readonly settingsRepo: SettingsRepository;
  readonly appRepo: AppRepository;
  readonly emailService: EmailService;
  readonly authService: AuthService;
  readonly adminService: AdminService;
}

export interface ResolvedAppContext {
  readonly app: AppRecord | null;
  readonly appId: string | null;
  readonly appName: string;
  readonly redirect: string;
  readonly allowSignups: boolean;
  readonly allowLogins: boolean;
}

export function parseHashIterations(raw: string): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_PBKDF2_ITERATIONS) {
    return MAX_PBKDF2_ITERATIONS;
  }
  return Math.min(parsed, MAX_PBKDF2_ITERATIONS);
}

export function parseRetentionDays(raw: string): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    return 30;
  }
  return parsed;
}

export function createRuntimeServices(
  env: CloudflareBindings,
  config: DerbentConfig,
  disableEmailQueue = false,
): RuntimeServices {
  const logger = new Logger(config.LOG_LEVEL || "info");
  const userRepo = new UserRepository(env.DB);
  const oauthIdentityRepo = new OAuthIdentityRepository(env.DB);
  const sessionRepo = new SessionRepository(env.KV);
  const tokenRepo = new TokenRepository(env.DB, env.DERBENT_ENCRYPTION_KEY);
  const userTokenVersionRepo = new UserTokenVersionRepository(env.KV);
  const auditLogRepo = new AuditLogRepository(env.DB);
  const loginAttemptRepo = new LoginAttemptRepository(env.DB);
  const settingsRepo = new SettingsRepository(env.DB, env.KV);
  const appRepo = new AppRepository(env.DB, env.KV);

  const isDev = config.APP_ENV === "development";
  const activeQueue = isDev || disableEmailQueue ? undefined : env.EMAIL_QUEUE;

  const emailService = new EmailService(
    isDev,
    config.APP_NAME,
    config.BASE_URL,
    config.RESEND_API_KEY || "",
    config.RESEND_DOMAIN || "",
    activeQueue,
    logger,
  );

  const hashIterations = parseHashIterations(config.PBKDF2_ITERATIONS);
  const globalAllowLogins = isConfigFlagEnabled(config.ALLOW_LOGINS, true);
  const globalAllowSignups = isConfigFlagEnabled(config.ALLOW_SIGNUPS, true);

  const authService = new AuthService(
    userRepo,
    oauthIdentityRepo,
    sessionRepo,
    tokenRepo,
    userTokenVersionRepo,
    appRepo,
    emailService,
    auditLogRepo,
    loginAttemptRepo,
    hashIterations,
    env.DERBENT_ENCRYPTION_KEY,
    globalAllowLogins,
    globalAllowSignups,
  );

  const adminService = new AdminService(
    userRepo,
    oauthIdentityRepo,
    auditLogRepo,
    userTokenVersionRepo,
    appRepo,
    settingsRepo,
    tokenRepo,
    hashIterations,
  );

  return {
    config,
    logger,
    userRepo,
    oauthIdentityRepo,
    sessionRepo,
    tokenRepo,
    userTokenVersionRepo,
    auditLogRepo,
    loginAttemptRepo,
    settingsRepo,
    appRepo,
    emailService,
    authService,
    adminService,
  };
}

export function getClientInfo(c: Context<HonoEnv>): { readonly ip: string; readonly userAgent: string } {
  return {
    ip: c.req.header("cf-connecting-ip")?.trim() || "unknown",
    userAgent: c.req.header("user-agent")?.trim() ?? "",
  };
}

/**
 * Resolves admin operator attribution headers forwarded by a trusted Admin Dashboard Worker.
 * Must only be called after `adminAuth()` has verified the Bearer secret.
 */
export function getAdminActorInfo(c: Context<HonoEnv>): AdminActorContext {
  return {
    ip: c.req.header("x-admin-client-ip")?.trim() || c.req.header("cf-connecting-ip")?.trim() || "service-binding",
    userAgent: c.req.header("x-admin-user-agent")?.trim() || c.req.header("user-agent")?.trim() || "service-binding",
  };
}

export async function readJsonBody(c: Context<HonoEnv>, maxBytes = DEFAULT_AUTH_JSON_MAX_BYTES): Promise<unknown> {
  const contentLengthHeader = c.req.header("content-length");
  if (contentLengthHeader) {
    const declaredBytes = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
      throw new AppError("Request body is too large.", 413, "PAYLOAD_TOO_LARGE");
    }
  }

  const body = c.req.raw.body;
  if (!body) {
    throw new AppError("Invalid JSON request body.", 400, "INVALID_JSON");
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new AppError("Request body is too large.", 413, "PAYLOAD_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return JSON.parse(new TextDecoder().decode(merged)) as unknown;
  } catch {
    throw new AppError("Invalid JSON request body.", 400, "INVALID_JSON");
  }
}

export function getAllowedAppOrigins(appRecord: AppRecord, appEnv?: string): readonly string[] {
  return appEnv === "development" ? [appRecord.prod_url, appRecord.dev_url] : [appRecord.prod_url];
}

export async function resolveAllowedOriginsForApp(
  appRepo: AppRepository,
  appRecord: AppRecord | null,
  appEnv?: string,
  baseUrl?: string,
): Promise<readonly string[]> {
  if (appRecord !== null) {
    return getAllowedAppOrigins(appRecord, appEnv);
  }

  const allApps = await appRepo.findAll();
  const origins = new Set<string>();
  if (baseUrl?.trim()) {
    origins.add(baseUrl.trim());
  }
  for (const candidate of allApps) {
    if (candidate.allow_logins === 1) {
      for (const origin of getAllowedAppOrigins(candidate, appEnv)) {
        origins.add(origin);
      }
    }
  }
  return Array.from(origins);
}

export async function resolveTargetApp(
  appRepo: AppRepository,
  config: DerbentConfig,
  rawAppId?: string | null,
  rawRedirect?: string,
  strictAppId = false,
): Promise<ResolvedAppContext> {
  const targetId = rawAppId?.trim() || null;
  const globalAllowLogins = isConfigFlagEnabled(config.ALLOW_LOGINS, true);
  const globalAllowSignups = isConfigFlagEnabled(config.ALLOW_SIGNUPS, true);

  if (targetId !== null) {
    const appRecord = await appRepo.findById(targetId);
    if (!appRecord) {
      if (strictAppId) {
        throw new AppError("Target application was not found.", 404, "APP_NOT_FOUND");
      }
      return {
        app: null,
        appId: null,
        appName: config.APP_NAME,
        redirect: sanitizeRedirect(rawRedirect ?? "/", [], config.BASE_URL),
        allowSignups: globalAllowSignups,
        allowLogins: globalAllowLogins,
      };
    }

    const allowedOrigins = getAllowedAppOrigins(appRecord, config.APP_ENV);
    const redirect = sanitizeRedirect(rawRedirect ?? "/", allowedOrigins, config.BASE_URL);
    return {
      app: appRecord,
      appId: appRecord.id,
      appName: appRecord.name,
      redirect,
      allowSignups: globalAllowSignups && appRecord.allow_signups === 1,
      allowLogins: globalAllowLogins && appRecord.allow_logins === 1,
    };
  }

  const allowedOrigins = await resolveAllowedOriginsForApp(appRepo, null, config.APP_ENV, config.BASE_URL);
  const redirect = sanitizeRedirect(rawRedirect ?? "/", allowedOrigins, config.BASE_URL);
  return {
    app: null,
    appId: null,
    appName: config.APP_NAME,
    redirect,
    allowSignups: globalAllowSignups,
    allowLogins: globalAllowLogins,
  };
}

export async function clearCurrentSessions(c: Context<HonoEnv>): Promise<void> {
  const authService = c.get("authService");
  const logger = c.get("logger");
  const cookieHeader = c.req.header("Cookie") ?? "";

  for (const existingSessionId of parseCookieHeaderAll(cookieHeader, SESSION_COOKIE_NAME)) {
    try {
      await authService.logout(existingSessionId);
    } catch (error: unknown) {
      if (error instanceof Error) {
        logger.warn(`Failed to clean up previous session: ${error.message}`);
      }
    }
  }
}

/**
 * Expires both host-only and domain-scoped session cookies so stale cookies
 * cannot linger after logout or password rotation.
 */
export function clearSessionCookies(c: Context<HonoEnv>, config: DerbentConfig): void {
  deleteCookie(c, SESSION_COOKIE_NAME, buildHostCookieOptions(config));
  if (config.APP_ENV === "production" && config.COOKIE_DOMAIN) {
    deleteCookie(c, SESSION_COOKIE_NAME, buildCookieOptions(config));
  }
}

export function handleApiError(c: Context<HonoEnv>, error: unknown): Response {
  if (error instanceof AppError) {
    const response: ApiResponse<never> = {
      success: false,
      error: {
        code: error.code,
        message: error.message,
      },
    };
    return c.json(response, error.status);
  }

  c.get("logger").error("Unhandled API error:", error);
  const response: ApiResponse<never> = {
    success: false,
    error: {
      code: "INTERNAL_ERROR",
      message: "An unexpected system error occurred. Please try again later.",
    },
  };
  return c.json(response, 500);
}
