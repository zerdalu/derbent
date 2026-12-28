import type { ApiResponse } from "@shared/types/api-response";
import { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { HonoEnv } from "@worker/types/hono-env";
import { constantTimeEqual } from "@worker/utils/crypto";
import { normalizeRateLimitIp } from "@worker/utils/ip";
import { resolveTargetApp } from "@worker/utils/runtime";
import type { Context, MiddlewareHandler } from "hono";

const MAX_ADMIN_AUTH_IP_FAILURES = 5;
const MAX_ADMIN_AUTH_GLOBAL_FAILURES = 20;
const ADMIN_AUTH_FAILURE_WINDOW_SECONDS = 300;
const DEFAULT_RATE_LIMIT_PERIOD_SECONDS = 60;

export const RateLimitBuckets = {
  Credentials: "credentials",
  TwoFactor: "2fa",
  Email: "email",
  Token: "token",
  OAuth: "oauth",
} as const;

export type RateLimitBucket = (typeof RateLimitBuckets)[keyof typeof RateLimitBuckets];

export interface RateLimitOptions {
  readonly onLimit?: "json" | "oauth-redirect";
}

function parseRetryAfterSeconds(raw: string | undefined): number {
  const parsed = Number.parseInt(raw ?? "", 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    return DEFAULT_RATE_LIMIT_PERIOD_SECONDS;
  }
  return parsed;
}

async function buildOAuthRateLimitRedirect(c: Context<HonoEnv>): Promise<string> {
  const params = new URLSearchParams();
  const rawAppId = c.req.query("app_id");
  const rawRedirect = c.req.query("redirect");

  if (rawAppId || rawRedirect) {
    try {
      const resolved = await resolveTargetApp(c.get("appRepo"), c.get("config"), rawAppId, rawRedirect);
      if (resolved.appId) {
        params.set("app_id", resolved.appId);
      }
      if (resolved.redirect !== "/") {
        params.set("redirect", resolved.redirect);
      }
    } catch {
      // Fall back cleanly to /login?error=too_many_requests
    }
  }

  params.set("error", "too_many_requests");
  return `/login?${params.toString()}`;
}

export const rateLimit = (bucket: RateLimitBucket, options: RateLimitOptions = {}): MiddlewareHandler<HonoEnv> => {
  const onLimit = options.onLimit ?? "json";

  return async (c, next) => {
    const rawIp = c.req.header("cf-connecting-ip") ?? "";
    const normalizedIp = normalizeRateLimitIp(rawIp, "global");
    const rateLimitKey = `${bucket}:${normalizedIp}`;
    const { success } = await c.env.AUTH_LIMITER.limit({ key: rateLimitKey });

    if (!success) {
      c.get("logger").warn(`Rate limit exceeded for bucket key: ${rateLimitKey}`);

      if (onLimit === "oauth-redirect") {
        const redirectLocation = await buildOAuthRateLimitRedirect(c);
        return c.redirect(redirectLocation, 302);
      }

      const retryAfterSeconds = parseRetryAfterSeconds(c.env.AUTH_RATE_LIMIT_PERIOD);
      const errorResponse: ApiResponse<never> = {
        success: false,
        error: {
          code: "TOO_MANY_REQUESTS",
          message: "Too many attempts in a short period. Please wait a moment and try again.",
        },
      };
      return c.json(errorResponse, 429, {
        "Retry-After": String(retryAfterSeconds),
      });
    }

    await next();
  };
};

export const adminAuth = (): MiddlewareHandler<HonoEnv> => {
  return async (c, next) => {
    const secret = c.env.DERBENT_ADMIN_API_KEY?.trim();

    if (!secret) {
      c.get("logger").error("[ADMIN API] Missing DERBENT_ADMIN_API_KEY in environment variables.");
      const errorResponse: ApiResponse<never> = {
        success: false,
        error: {
          code: "INTERNAL_ERROR",
          message: "Admin API is not configured on this instance.",
        },
      };
      return c.json(errorResponse, 500);
    }

    // Verify the 256-bit Bearer secret first so valid callers never pay a D1 read
    // and cannot be DoS'ed by failed attempts or mid-rotation mismatches.
    const authHeader = c.req.header("Authorization");
    const isAuthorized = Boolean(authHeader) && (await constantTimeEqual(authHeader ?? "", `Bearer ${secret}`));

    if (isAuthorized) {
      await next();
      return;
    }

    // Never trust x-admin-client-ip or x-admin-user-agent before authentication succeeds.
    const sourceIp = c.req.header("cf-connecting-ip")?.trim() || "service-binding";
    const sourceUa = c.req.header("user-agent")?.trim() || "service-binding";
    const tokenRepo = c.get("tokenRepo");
    const counts = await tokenRepo.incrementAdminAuthFailures(sourceIp, ADMIN_AUTH_FAILURE_WINDOW_SECONDS);

    if (counts.ipFailures <= MAX_ADMIN_AUTH_IP_FAILURES && counts.globalFailures <= MAX_ADMIN_AUTH_GLOBAL_FAILURES) {
      const auditLogRepo = new AuditLogRepository(c.env.DB);
      await auditLogRepo.log({
        action: "admin_auth_failed",
        ip: sourceIp,
        userAgent: sourceUa,
        details: {
          method: c.req.method,
          path: c.req.path,
          ipFailures: counts.ipFailures,
          globalFailures: counts.globalFailures,
        },
      });
    }

    if (counts.ipFailures >= MAX_ADMIN_AUTH_IP_FAILURES || counts.globalFailures >= MAX_ADMIN_AUTH_GLOBAL_FAILURES) {
      c.get("logger").warn(`[ADMIN API] Failed auth rate limit exceeded for caller: ${sourceIp}`);
      const rateLimited: ApiResponse<never> = {
        success: false,
        error: {
          code: "TOO_MANY_REQUESTS",
          message: "Too many failed authentication attempts. Please wait a few minutes and try again.",
        },
      };
      return c.json(rateLimited, 429, {
        "Retry-After": String(ADMIN_AUTH_FAILURE_WINDOW_SECONDS),
      });
    }

    const unauthorized: ApiResponse<never> = {
      success: false,
      error: {
        code: "UNAUTHORIZED",
        message: "Unauthorized",
      },
    };
    return c.json(unauthorized, 401);
  };
};
