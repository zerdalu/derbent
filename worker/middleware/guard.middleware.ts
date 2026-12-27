import type { ApiResponse } from "@shared/types/api-response";
import { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { HonoEnv } from "@worker/types/hono-env";
import { constantTimeEqual } from "@worker/utils/crypto";
import { normalizeRateLimitIp } from "@worker/utils/ip";
import { getAdminActorInfo, resolveTargetApp } from "@worker/utils/runtime";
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
    const secret = c.env.DERBENT_API_KEY;

    if (!secret) {
      c.get("logger").error("[ADMIN API] Missing DERBENT_API_KEY in environment variables.");
      const errorResponse: ApiResponse<never> = {
        success: false,
        error: {
          code: "INTERNAL_ERROR",
          message: "Admin API is not configured on this instance.",
        },
      };
      return c.json(errorResponse, 500);
    }

    const actor = getAdminActorInfo(c);
    const tokenRepo = c.get("tokenRepo");

    // Check failure counters BEFORE evaluating the secret so brute-force attempts are blocked
    // even if a guess is correct, and enforce a global cap immune to spoofed x-admin-client-ip headers.
    const priorFailures = await tokenRepo.getAdminAuthFailureCounts(actor.ip);
    if (
      priorFailures.ipFailures >= MAX_ADMIN_AUTH_IP_FAILURES ||
      priorFailures.globalFailures >= MAX_ADMIN_AUTH_GLOBAL_FAILURES
    ) {
      c.get("logger").warn(`[ADMIN API] Pre-auth failure limit active for caller: ${actor.ip}`);
      const rateLimited: ApiResponse<never> = {
        success: false,
        error: {
          code: "TOO_MANY_REQUESTS",
          message: "Too many failed authentication attempts. Please wait a few minutes and try again.",
        },
      };
      return c.json(rateLimited, 429);
    }

    const authHeader = c.req.header("Authorization");
    const isAuthorized = Boolean(authHeader) && (await constantTimeEqual(authHeader ?? "", `Bearer ${secret}`));

    if (!isAuthorized) {
      const counts = await tokenRepo.incrementAdminAuthFailures(actor.ip, ADMIN_AUTH_FAILURE_WINDOW_SECONDS);

      if (counts.ipFailures <= MAX_ADMIN_AUTH_IP_FAILURES && counts.globalFailures <= MAX_ADMIN_AUTH_GLOBAL_FAILURES) {
        const auditLogRepo = new AuditLogRepository(c.env.DB);
        await auditLogRepo.log({
          action: "admin_auth_failed",
          ip: actor.ip,
          userAgent: actor.userAgent,
          details: {
            method: c.req.method,
            path: c.req.path,
            ipFailures: counts.ipFailures,
            globalFailures: counts.globalFailures,
          },
        });
      }

      if (counts.ipFailures >= MAX_ADMIN_AUTH_IP_FAILURES || counts.globalFailures >= MAX_ADMIN_AUTH_GLOBAL_FAILURES) {
        c.get("logger").warn(`[ADMIN API] Failed auth rate limit exceeded for caller: ${actor.ip}`);
        const rateLimited: ApiResponse<never> = {
          success: false,
          error: {
            code: "TOO_MANY_REQUESTS",
            message: "Too many failed authentication attempts. Please wait a few minutes and try again.",
          },
        };
        return c.json(rateLimited, 429);
      }

      const unauthorized: ApiResponse<never> = {
        success: false,
        error: {
          code: "UNAUTHORIZED",
          message: "Unauthorized",
        },
      };
      return c.json(unauthorized, 401);
    }

    await next();
  };
};
