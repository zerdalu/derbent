import type { ApiResponse } from "@shared/types/api-response";
import { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { HonoEnv } from "@worker/types/hono-env";
import { constantTimeEqual } from "@worker/utils/crypto";
import { getAdminActorInfo } from "@worker/utils/runtime";
import type { MiddlewareHandler } from "hono";

export const rateLimit = (): MiddlewareHandler<HonoEnv> => {
  return async (c, next) => {
    const ip = c.req.header("cf-connecting-ip") || "global";
    const { success } = await c.env.AUTH_LIMITER.limit({ key: ip });

    if (!success) {
      c.get("logger").warn(`Rate limit exceeded for IP: ${ip}`);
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

    const authHeader = c.req.header("Authorization");
    const isAuthorized = Boolean(authHeader) && (await constantTimeEqual(authHeader ?? "", `Bearer ${secret}`));

    if (!isAuthorized) {
      const actor = getAdminActorInfo(c);
      const auditLogRepo = new AuditLogRepository(c.env.DB);
      await auditLogRepo.log({
        action: "admin_auth_failed",
        ip: actor.ip,
        userAgent: actor.userAgent,
        details: {
          method: c.req.method,
          path: c.req.path,
        },
      });

      const { success } = await c.env.AUTH_LIMITER.limit({ key: `admin_auth_fail:${actor.ip}` });
      if (!success) {
        c.get("logger").warn(`[ADMIN API] Failed auth rate limit exceeded for caller: ${actor.ip}`);
        const rateLimited: ApiResponse<never> = {
          success: false,
          error: {
            code: "TOO_MANY_REQUESTS",
            message: "Too many failed authentication attempts. Please wait a minute and try again.",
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
