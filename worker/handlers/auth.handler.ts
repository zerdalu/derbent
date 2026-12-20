import {
  LoginInputSchema,
  RegisterInputSchema,
  VerifyEmailInputSchema,
  type AppViewConfig,
  type AuthContextData,
  type DashboardData,
  type LoginResultData,
  type PublicSessionSummary,
  type RedirectResultData,
  type SuccessMessageData,
} from "@shared/schemas/auth";
import type { ApiResponse } from "@shared/types/api-response";
import { TWO_FACTOR_CHALLENGE_COOKIE } from "@worker/handlers/auth-two-factor.handler";
import { getActiveSession, validationError } from "@worker/handlers/http.utils";
import { isConfigFlagEnabled } from "@worker/middleware/config.middleware";
import { AppError } from "@worker/types/errors";
import type { HonoEnv } from "@worker/types/hono-env";
import { buildCookieOptions, buildHostCookieOptions, SESSION_COOKIE_NAME } from "@worker/utils/cookie";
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

export class AuthHandler {
  static async getDashboard(c: Context<HonoEnv>): Promise<Response> {
    try {
      const authService = c.get("authService");
      const appRepo = c.get("appRepo");
      const config = c.get("config");

      const allowLogins = isConfigFlagEnabled(config.ALLOW_LOGINS, true);
      const allowSignups = isConfigFlagEnabled(config.ALLOW_SIGNUPS, true);

      const active = await getActiveSession(c);
      let sessionSummary: PublicSessionSummary | null = null;

      if (active) {
        const user = await authService.getUser(active.session.userId);
        const hasPassword = user ? !user.phash.startsWith("OAUTH:") : true;
        sessionSummary = {
          userId: active.session.userId,
          email: active.session.email,
          createdAt: active.session.createdAt,
          hasPassword,
        };
      }

      const allApps = await appRepo.findAll();
      const apps: AppViewConfig[] = allApps
        .filter((appRecord) => appRecord.show_on_dashboard === 1)
        .map((appRecord) => ({
          id: appRecord.id,
          name: appRecord.name,
          description: appRecord.description || "",
          icon: appRecord.icon || null,
          url: config.APP_ENV === "development" ? appRecord.dev_url : appRecord.prod_url,
          allowSignups: allowSignups && appRecord.allow_signups === 1,
          allowLogins: allowLogins && appRecord.allow_logins === 1,
        }));

      const response: ApiResponse<DashboardData> = {
        success: true,
        data: {
          appName: config.APP_NAME,
          allowLogins,
          allowSignups,
          session: sessionSummary,
          apps,
        },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async getAuthContext(c: Context<HonoEnv>): Promise<Response> {
    try {
      const config = c.get("config");
      const resolved = await resolveTargetApp(c.get("appRepo"), config, c.req.query("app_id"), c.req.query("redirect"));

      const response: ApiResponse<AuthContextData> = {
        success: true,
        data: {
          appName: config.APP_NAME,
          appId: resolved.appId,
          targetAppName: resolved.appName,
          redirect: resolved.redirect,
          allowSignups: resolved.allowSignups,
          allowLogins: resolved.allowLogins,
          providers: {
            github: Boolean(config.GITHUB_CLIENT_ID && config.GITHUB_CLIENT_SECRET),
            google: Boolean(config.GOOGLE_CLIENT_ID && config.GOOGLE_CLIENT_SECRET),
          },
        },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async login(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(LoginInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Invalid login details.");
      }

      const config = c.get("config");
      const resolved = await resolveTargetApp(
        c.get("appRepo"),
        config,
        result.output.appId,
        result.output.redirect,
        true,
      );
      const authService = c.get("authService");
      const { ip, userAgent } = getClientInfo(c);

      try {
        const loginResult = await authService.login(
          result.output.email,
          result.output.password,
          resolved.appId,
          ip,
          userAgent,
        );

        if (loginResult.requires2FA) {
          setCookie(c, TWO_FACTOR_CHALLENGE_COOKIE, loginResult.twoFactorToken, buildHostCookieOptions(config, 300));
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
        if (error instanceof AppError && error.code === "EMAIL_NOT_VERIFIED") {
          await authService.requestNewVerification(
            result.output.email,
            resolved.appId,
            resolved.redirect,
            ip,
            userAgent,
          );
          const response: ApiResponse<LoginResultData> = {
            success: true,
            data: {
              status: "verification_required",
              appId: resolved.appId,
              redirect: resolved.redirect,
            },
          };
          return c.json(response, 200);
        }
        throw error;
      }
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async register(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(RegisterInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Invalid registration details.");
      }

      const resolved = await resolveTargetApp(
        c.get("appRepo"),
        c.get("config"),
        result.output.appId,
        result.output.redirect,
        true,
      );
      const { ip, userAgent } = getClientInfo(c);

      await c
        .get("authService")
        .register(result.output.email, result.output.password, resolved.appId, resolved.redirect, ip, userAgent);

      const response: ApiResponse<RedirectResultData> = {
        success: true,
        data: { redirect: resolved.redirect },
      };
      return c.json(response, 201);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }

  static async verifyEmail(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(VerifyEmailInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Verification token is required.");
      }

      const { ip, userAgent } = getClientInfo(c);
      await c.get("authService").verifyEmailToken(result.output.token, ip, userAgent);

      const response: ApiResponse<SuccessMessageData> = {
        success: true,
        data: { message: "Email verified successfully. You can now sign in." },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }
}
