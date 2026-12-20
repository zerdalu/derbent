import { AppActionInputSchema, type RedirectResultData } from "@shared/schemas/auth";
import type { ApiResponse } from "@shared/types/api-response";
import { getActiveSession, validationError } from "@worker/handlers/http.utils";
import { AppError } from "@worker/types/errors";
import type { HonoEnv } from "@worker/types/hono-env";
import { buildCookieOptions, parseCookieHeaderAll, SESSION_COOKIE_NAME } from "@worker/utils/cookie";
import { getClientInfo, handleApiError, readJsonBody, resolveTargetApp } from "@worker/utils/runtime";
import type { Context } from "hono";
import { deleteCookie } from "hono/cookie";
import * as v from "valibot";

export class AuthSessionHandler {
  static async logout(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(AppActionInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Invalid logout payload.");
      }

      const config = c.get("config");
      const resolved = await resolveTargetApp(c.get("appRepo"), config, result.output.appId, result.output.redirect);
      const authService = c.get("authService");
      const cookieOptions = buildCookieOptions(config);
      const cookieHeader = c.req.header("Cookie") ?? "";

      for (const sessionId of parseCookieHeaderAll(cookieHeader, SESSION_COOKIE_NAME)) {
        try {
          await authService.logout(sessionId);
        } catch (error: unknown) {
          if (error instanceof Error) {
            c.get("logger").warn(`Logout session revocation failed: ${error.message}`);
          }
        }
      }

      deleteCookie(c, SESSION_COOKIE_NAME, cookieOptions);

      const response: ApiResponse<RedirectResultData> = {
        success: true,
        data: { redirect: resolved.redirect },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async logoutAll(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(AppActionInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Invalid payload.");
      }

      const config = c.get("config");
      const resolved = await resolveTargetApp(c.get("appRepo"), config, result.output.appId, result.output.redirect);
      const authService = c.get("authService");
      const { ip, userAgent } = getClientInfo(c);
      const cookieHeader = c.req.header("Cookie") ?? "";

      const active = await getActiveSession(c, true);
      if (!active) {
        throw new AppError("Authentication required.", 401);
      }

      await authService.logoutAll(active.session.userId, ip, userAgent);

      for (const sessionId of parseCookieHeaderAll(cookieHeader, SESSION_COOKIE_NAME)) {
        try {
          await authService.logout(sessionId);
        } catch (error: unknown) {
          if (error instanceof Error) {
            c.get("logger").debug(`Session cleanup skipped: ${error.message}`);
          }
        }
      }

      deleteCookie(c, SESSION_COOKIE_NAME, buildCookieOptions(config));

      const response: ApiResponse<RedirectResultData> = {
        success: true,
        data: { redirect: resolved.redirect },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }
}
