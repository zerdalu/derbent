import {
  MagicLinkPreviewInputSchema,
  MagicLinkRequestInputSchema,
  VerifyMagicLinkInputSchema,
  type LoginResultData,
  type MagicLinkPreviewData,
  type SuccessMessageData,
} from "@shared/schemas/auth";
import type { ApiResponse } from "@shared/types/api-response";
import { validationError } from "@worker/handlers/http.utils";
import { AppError } from "@worker/types/errors";
import type { HonoEnv } from "@worker/types/hono-env";
import {
  buildCookieOptions,
  buildHostCookieOptions,
  resolveHostCookieName,
  SESSION_COOKIE_NAME,
  TWO_FACTOR_CHALLENGE_COOKIE_BASE,
} from "@worker/utils/cookie";
import {
  clearCurrentSessions,
  getClientInfo,
  handleApiError,
  readJsonBody,
  resolveTargetApp,
} from "@worker/utils/runtime";
import type { Context } from "hono";
import { setCookie } from "hono/cookie";
import * as v from "valibot";

export class AuthMagicLinkHandler {
  static async requestMagicLink(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(MagicLinkRequestInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Please enter a valid email address.");
      }

      const resolved = await resolveTargetApp(
        c.get("appRepo"),
        c.get("config"),
        result.output.appId,
        result.output.redirect,
        true,
      );
      const { ip, userAgent } = getClientInfo(c);

      try {
        await c
          .get("authService")
          .requestMagicLink(result.output.email, resolved.appId, resolved.redirect, ip, userAgent);
      } catch (error: unknown) {
        if (error instanceof AppError && error.status === 403) {
          throw error;
        }
        if (error instanceof Error) {
          c.get("logger").warn(`Magic link request error: ${error.message}`);
        }
      }

      const response: ApiResponse<SuccessMessageData> = {
        success: true,
        data: {
          message: "If an account exists, we've sent a magic link to your inbox.",
        },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async previewMagicLink(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(MagicLinkPreviewInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Magic link token is required.");
      }

      const preview = await c.get("authService").previewMagicLink(result.output.token);
      const response: ApiResponse<MagicLinkPreviewData> = {
        success: true,
        data: { maskedEmail: preview.maskedEmail },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async verifyMagicLink(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(VerifyMagicLinkInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Magic link token is required.");
      }

      const config = c.get("config");
      const resolved = await resolveTargetApp(
        c.get("appRepo"),
        config,
        result.output.appId,
        result.output.redirect,
        true,
      );
      const { ip, userAgent } = getClientInfo(c);

      const loginResult = await c
        .get("authService")
        .verifyMagicLink(result.output.token, resolved.appId, ip, userAgent);

      if (loginResult.requires2FA) {
        const challengeCookieName = resolveHostCookieName(TWO_FACTOR_CHALLENGE_COOKIE_BASE, config);
        setCookie(c, challengeCookieName, loginResult.twoFactorToken, buildHostCookieOptions(config, 300));
        const response: ApiResponse<LoginResultData> = {
          success: true,
          data: {
            status: "requires_2fa",
            appId: resolved.appId,
            redirect: resolved.redirect,
          },
        };
        return c.json(response, 200);
      }

      await clearCurrentSessions(c);
      const cookieOpts = buildCookieOptions(config, 86400);
      setCookie(c, SESSION_COOKIE_NAME, loginResult.sessionId, cookieOpts);

      const response: ApiResponse<LoginResultData> = {
        success: true,
        data: {
          status: "authenticated",
          redirect: resolved.redirect,
        },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }
}
