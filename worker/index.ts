import type { HealthData, RpcLogoutResult, RpcVerifyResult } from "@shared/schemas/auth";
import type { ApiResponse } from "@shared/types/api-response";
import { AdminUserHandler } from "@worker/handlers/admin-user.handler";
import { AdminHandler } from "@worker/handlers/admin.handler";
import { AuthMagicLinkHandler } from "@worker/handlers/auth-magic-link.handler";
import { AuthPasswordHandler } from "@worker/handlers/auth-password.handler";
import { AuthSessionHandler } from "@worker/handlers/auth-session.handler";
import { AuthTwoFactorHandler } from "@worker/handlers/auth-two-factor.handler";
import { AuthHandler } from "@worker/handlers/auth.handler";
import { OAuthHandler } from "@worker/handlers/oauth.handler";
import { configMiddleware, resolveEffectiveConfig } from "@worker/middleware/config.middleware";
import { csrfProtection } from "@worker/middleware/csrf.middleware";
import { adminAuth, rateLimit, RateLimitBuckets } from "@worker/middleware/guard.middleware";
import { EmailQueueMessageSchema } from "@worker/services/email.service";
import { AppError } from "@worker/types/errors";
import type { HonoEnv } from "@worker/types/hono-env";
import type { EmailQueueMessage } from "@worker/types/models";
import { parseCookieHeaderAll, SESSION_COOKIE_NAME } from "@worker/utils/cookie";
import { createRuntimeServices, parseRetentionDays } from "@worker/utils/runtime";
import { WorkerEntrypoint } from "cloudflare:workers";
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { secureHeaders } from "hono/secure-headers";
import * as v from "valibot";

function resolveHttpErrorCode(status: number): string {
  switch (status) {
    case 400:
      return "BAD_REQUEST";
    case 401:
      return "UNAUTHORIZED";
    case 403:
      return "FORBIDDEN";
    case 404:
      return "NOT_FOUND";
    case 409:
      return "CONFLICT";
    case 413:
      return "PAYLOAD_TOO_LARGE";
    case 422:
      return "UNPROCESSABLE_ENTITY";
    case 429:
      return "TOO_MANY_REQUESTS";
    default:
      return status >= 500 ? "INTERNAL_ERROR" : "HTTP_ERROR";
  }
}

function attachCoreMiddleware(router: Hono<HonoEnv>): void {
  router.use(
    "*",
    secureHeaders({
      xFrameOptions: "DENY",
      referrerPolicy: "strict-origin-when-cross-origin",
      contentSecurityPolicy: {
        defaultSrc: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
      },
    }),
  );
  router.use("*", async (c, next) => {
    await next();
    c.res.headers.set("Cache-Control", "no-store");
    c.res.headers.set("Pragma", "no-cache");
  });
  router.use("*", configMiddleware());

  router.use("*", async (c, next) => {
    const services = createRuntimeServices(c.env, c.get("config"));
    c.set("logger", services.logger);
    c.set("appRepo", services.appRepo);
    c.set("tokenRepo", services.tokenRepo);
    c.set("authService", services.authService);
    c.set("adminService", services.adminService);
    await next();
  });
}

function attachErrorHandlers(router: Hono<HonoEnv>): void {
  router.notFound((c): Response => {
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");
    const notFoundResponse: ApiResponse<never> = {
      success: false,
      error: {
        code: "NOT_FOUND",
        message: "The requested edge endpoint was not found",
      },
    };
    return c.json(notFoundResponse, 404);
  });

  router.onError((err, c): Response => {
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");
    if (err instanceof HTTPException) {
      if (err.res) {
        return err.getResponse();
      }

      const isServerError = err.status >= 500;
      if (isServerError) {
        console.error("Worker HTTP error:", err);
      }

      const httpErrorResponse: ApiResponse<never> = {
        success: false,
        error: {
          code: resolveHttpErrorCode(err.status),
          message: isServerError ? "An internal server error occurred" : err.message || "Request failed",
        },
      };
      return c.json(httpErrorResponse, err.status);
    }

    console.error("Worker error:", err);
    const errorResponse: ApiResponse<never> = {
      success: false,
      error: {
        code: "INTERNAL_ERROR",
        message: "An internal server error occurred",
      },
    };
    return c.json(errorResponse, 500);
  });
}

const app = new Hono<HonoEnv>();
attachCoreMiddleware(app);

app.get("/api/health", (c): Response => {
  const successResponse: ApiResponse<HealthData> = {
    success: true,
    data: {
      status: "healthy",
      service: c.get("config").APP_NAME || "Derbent",
    },
  };
  return c.json(successResponse, 200);
});

// SPA Auth JSON API Routes
const authApiRoutes = new Hono<HonoEnv>();
authApiRoutes.use("*", csrfProtection());

authApiRoutes.get("/dashboard", (c) => AuthHandler.getDashboard(c));
authApiRoutes.get("/context", (c) => AuthHandler.getAuthContext(c));

authApiRoutes.post("/login", rateLimit(RateLimitBuckets.Credentials), (c) => AuthHandler.login(c));
authApiRoutes.post("/register", rateLimit(RateLimitBuckets.Email), (c) => AuthHandler.register(c));
authApiRoutes.post("/logout", (c) => AuthSessionHandler.logout(c));
authApiRoutes.post("/logout-all", (c) => AuthSessionHandler.logoutAll(c));

authApiRoutes.post("/verify-email", rateLimit(RateLimitBuckets.Token), (c) => AuthHandler.verifyEmail(c));
authApiRoutes.post("/forgot-password", rateLimit(RateLimitBuckets.Email), (c) => AuthPasswordHandler.forgotPassword(c));
authApiRoutes.post("/reset-password", rateLimit(RateLimitBuckets.Token), (c) => AuthPasswordHandler.resetPassword(c));
authApiRoutes.post("/change-password", rateLimit(RateLimitBuckets.Credentials), (c) =>
  AuthPasswordHandler.changePassword(c),
);

authApiRoutes.post("/magic-link/request", rateLimit(RateLimitBuckets.Email), (c) =>
  AuthMagicLinkHandler.requestMagicLink(c),
);
authApiRoutes.post("/magic-link/preview", rateLimit(RateLimitBuckets.Token), (c) =>
  AuthMagicLinkHandler.previewMagicLink(c),
);
authApiRoutes.post("/magic-link/verify", rateLimit(RateLimitBuckets.Token), (c) =>
  AuthMagicLinkHandler.verifyMagicLink(c),
);

authApiRoutes.get("/2fa/setup", (c) => AuthTwoFactorHandler.getTwoFactorSetup(c));
authApiRoutes.post("/2fa/enable", rateLimit(RateLimitBuckets.TwoFactor), (c) =>
  AuthTwoFactorHandler.enableTwoFactor(c),
);
authApiRoutes.post("/2fa/disable", rateLimit(RateLimitBuckets.TwoFactor), (c) =>
  AuthTwoFactorHandler.disableTwoFactor(c),
);
authApiRoutes.post("/2fa/verify", rateLimit(RateLimitBuckets.TwoFactor), (c) =>
  AuthTwoFactorHandler.verifyTwoFactorLogin(c),
);

app.route("/api/auth", authApiRoutes);

// OAuth Routes (kept at /auth/* for existing OAuth provider callback configurations)
const oauthRateLimit = rateLimit(RateLimitBuckets.OAuth, { onLimit: "oauth-redirect" });
app.get("/auth/github", oauthRateLimit, (c) => OAuthHandler.handleGitHubLogin(c));
app.get("/auth/github/callback", oauthRateLimit, (c) => OAuthHandler.handleGitHubCallback(c));
app.get("/auth/google", oauthRateLimit, (c) => OAuthHandler.handleGoogleLogin(c));
app.get("/auth/google/callback", oauthRateLimit, (c) => OAuthHandler.handleGoogleCallback(c));

attachErrorHandlers(app);

// Internal Admin Dashboard API Router (unreachable from the public internet in production;
// accessed via Cloudflare Service Binding `adminFetch()` or internal `auth.internal` binding fetch)
const adminApp = new Hono<HonoEnv>();
attachCoreMiddleware(adminApp);

const adminRoutes = new Hono<HonoEnv>();
adminRoutes.use("*", adminAuth());

adminRoutes.get("/stats", (c) => AdminHandler.getStats(c));
adminRoutes.get("/settings", (c) => AdminHandler.getSettings(c));
adminRoutes.patch("/settings", (c) => AdminHandler.updateSettings(c));

adminRoutes.get("/apps", (c) => AdminHandler.getApps(c));
adminRoutes.get("/apps/:id", (c) => AdminHandler.getApp(c));
adminRoutes.post("/apps", (c) => AdminHandler.createApp(c));
adminRoutes.patch("/apps/:id", (c) => AdminHandler.updateApp(c));
adminRoutes.delete("/apps/:id", (c) => AdminHandler.deleteApp(c));

adminRoutes.get("/users", (c) => AdminUserHandler.getUsers(c));
adminRoutes.get("/users/:id", (c) => AdminUserHandler.getUser(c));
adminRoutes.patch("/users/:id", (c) => AdminUserHandler.updateUser(c));
adminRoutes.post("/users/:id/password", (c) => AdminUserHandler.forceResetPassword(c));
adminRoutes.delete("/users/:id/2fa", (c) => AdminUserHandler.disable2FA(c));
adminRoutes.delete("/users/:id", (c) => AdminUserHandler.deleteUser(c));
adminRoutes.delete("/users/:id/sessions", (c) => AdminUserHandler.revokeSessions(c));
adminRoutes.post("/users/:id/lock", (c) => AdminUserHandler.lockAccount(c));

adminRoutes.get("/audit-logs", (c) => AdminHandler.getAuditLogs(c));
adminRoutes.get("/users/:id/audit-logs", (c) => AdminUserHandler.getUserAuditLogs(c));

adminApp.route("/api/admin", adminRoutes);
attachErrorHandlers(adminApp);

function isInternalServiceBindingAdminFetch(request: Request, env: CloudflareBindings): boolean {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(request.url);
  } catch {
    return false;
  }

  if (!parsedUrl.pathname.startsWith("/api/admin")) {
    return false;
  }

  if (env.APP_ENV === "development") {
    return true;
  }

  // Public edge HTTP traffic through Cloudflare always carries cf-ray / cf-connecting-ip
  // and hits the configured public custom domain rather than an internal binding hostname.
  if (request.headers.has("cf-ray") || request.headers.has("cf-connecting-ip")) {
    return false;
  }

  return parsedUrl.hostname === "auth.internal" || parsedUrl.hostname === "derbent.internal";
}

function resolveSessionCookies(cookieHeader: string): readonly string[] {
  return parseCookieHeaderAll(cookieHeader, SESSION_COOKIE_NAME);
}

export { adminApp, app };

export default class DerbentWorker extends WorkerEntrypoint<CloudflareBindings> {
  async fetch(request: Request): Promise<Response> {
    if (isInternalServiceBindingAdminFetch(request, this.env)) {
      return adminApp.fetch(request, this.env, this.ctx);
    }
    return app.fetch(request, this.env, this.ctx);
  }

  /**
   * Internal Service Binding RPC entrypoint for the Admin Dashboard Worker.
   * Unreachable from the public HTTP internet; requires Bearer DERBENT_ADMIN_API_KEY authentication.
   */
  async adminFetch(request: Request): Promise<Response> {
    return adminApp.fetch(request, this.env, this.ctx);
  }

  async scheduled(controller: ScheduledController): Promise<void> {
    const config = await resolveEffectiveConfig(this.env);
    const services = createRuntimeServices(this.env, config, true);
    const retentionDays = parseRetentionDays(config.AUDIT_LOG_RETENTION_DAYS);

    services.logger.info(`[CRON] Event triggered: ${controller.cron}`);

    this.ctx.waitUntil(
      (async (): Promise<void> => {
        const [deletedLogs, deletedTokens, deletedCounters] = await Promise.all([
          services.auditLogRepo.prune(retentionDays),
          services.tokenRepo.pruneExpired(),
          services.loginAttemptRepo.pruneExpired(),
        ]);
        services.logger.info(
          `[CRON] Pruned ${deletedLogs} audit logs (> ${retentionDays}d), ${deletedTokens} expired tokens, ${deletedCounters} expired counters.`,
        );
      })(),
    );
  }

  async queue(batch: MessageBatch<EmailQueueMessage>): Promise<void> {
    const config = await resolveEffectiveConfig(this.env);
    const services = createRuntimeServices(this.env, config, true);

    services.logger.info(`[QUEUE] Processing batch of ${batch.messages.length} messages`);

    await Promise.allSettled(
      batch.messages.map(async (message) => {
        const rawBody: unknown = message.body;
        const parsed = v.safeParse(EmailQueueMessageSchema, rawBody);
        if (!parsed.success) {
          services.logger.warn(`[QUEUE] Dropping malformed email queue message ${message.id}`);
          message.ack();
          return;
        }

        try {
          await services.emailService.processMessage(parsed.output);
          message.ack();
        } catch (error: unknown) {
          services.logger.error(`[QUEUE] Failed to process message ${message.id}`, error);
          message.retry();
        }
      }),
    );
  }

  /**
   * Worker RPC endpoint for consuming Cloudflare Workers to verify user sessions.
   */
  async verifySession(
    cookieHeader: string,
    appId: string,
    clientIp: string,
    clientUserAgent: string,
  ): Promise<RpcVerifyResult> {
    const normalizedAppId = appId.trim();
    if (!normalizedAppId) {
      return {
        ok: false,
        status: 400,
        code: "BAD_REQUEST",
        message: "Missing appId",
      };
    }

    const normalizedUa = clientUserAgent.trim();
    if (!normalizedUa) {
      return {
        ok: false,
        status: 400,
        code: "BAD_REQUEST",
        message: "Missing client User-Agent context",
      };
    }

    const candidates = resolveSessionCookies(cookieHeader);
    if (candidates.length === 0) {
      return {
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Unauthorized",
      };
    }

    const config = await resolveEffectiveConfig(this.env);
    const services = createRuntimeServices(this.env, config, true);
    const normalizedIp = clientIp.trim() || "127.0.0.1";

    let lastError: unknown = null;

    for (const sessionId of candidates) {
      try {
        const session = await services.authService.verifySession(
          sessionId,
          normalizedAppId,
          normalizedIp,
          normalizedUa,
        );
        return { ok: true, session };
      } catch (error: unknown) {
        if (!(lastError instanceof AppError && lastError.status === 403)) {
          lastError = error;
        }
      }
    }

    if (lastError instanceof AppError) {
      const status = lastError.status === 403 ? 403 : lastError.status === 400 ? 400 : 401;
      return {
        ok: false,
        status,
        code: lastError.code,
        message: lastError.message,
      };
    }

    services.logger.error("[RPC verifySession] Unexpected error:", lastError);
    return {
      ok: false,
      status: 500,
      code: "INTERNAL_ERROR",
      message: "Internal Server Error",
    };
  }

  /**
   * Worker RPC endpoint for consuming Cloudflare Workers to revoke the active session.
   */
  async logoutSession(cookieHeader: string): Promise<RpcLogoutResult> {
    const candidates = resolveSessionCookies(cookieHeader);
    if (candidates.length === 0) {
      return {
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Unauthorized",
      };
    }

    const config = await resolveEffectiveConfig(this.env);
    const services = createRuntimeServices(this.env, config, true);

    let lastError: unknown = null;
    let loggedOutAny = false;

    for (const sessionId of candidates) {
      try {
        const existingSession = await services.sessionRepo.get(sessionId);
        if (!existingSession) {
          continue;
        }
        await services.authService.logout(sessionId);
        loggedOutAny = true;
      } catch (error: unknown) {
        lastError = error;
      }
    }

    if (loggedOutAny) {
      return { ok: true };
    }

    if (lastError instanceof AppError) {
      const status =
        lastError.status === 400 ? 400 : lastError.status === 401 ? 401 : lastError.status === 403 ? 403 : 500;
      return {
        ok: false,
        status,
        code: lastError.code,
        message: lastError.message,
      };
    }

    if (!lastError) {
      return {
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Session not found",
      };
    }

    services.logger.error("[RPC logoutSession] Unexpected error:", lastError);
    return {
      ok: false,
      status: 500,
      code: "INTERNAL_ERROR",
      message: "Internal Server Error",
    };
  }
}
