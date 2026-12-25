import type { ApiResponse } from "@shared/types/api-response";
import { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { HonoEnv } from "@worker/types/hono-env";
import { constantTimeEqual } from "@worker/utils/crypto";
import { normalizeRateLimitIp } from "@worker/utils/ip";
import { getAdminActorInfo } from "@worker/utils/runtime";
import type { MiddlewareHandler } from "hono";

const MAX_ADMIN_AUTH_IP_FAILURES = 5;
const MAX_ADMIN_AUTH_GLOBAL_FAILURES = 20;
const ADMIN_AUTH_FAILURE_WINDOW_SECONDS = 300;

export const rateLimit = (): MiddlewareHandler<HonoEnv> => {
  return async (c, next) => {
    const rawIp = c.req.header("cf-connecting-ip") ?? "";
    const rateLimitKey = normalizeRateLimitIp(rawIp, "global");
    const { success } = await c.env.AUTH_LIMITER.limit({ key: rateLimitKey });

    if (!success) {
      c.get("logger").warn(`Rate limit exceeded for IP bucket: ${rateLimitKey}`);
      const errorResponse: ApiResponse<never> = {
        success: false,
        error: {
          code: "TOO_MANY_REQUESTS",
          message: "Too many attempts in a short period. Please wait a minute and try again.",
        },
      };
      return c.json(errorResponse, 429);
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
