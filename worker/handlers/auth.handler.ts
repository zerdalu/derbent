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
  type VerifyEmailResultData,
} from "@shared/schemas/auth";
import type { ApiResponse } from "@shared/types/api-response";
import { getActiveSession, validationError } from "@worker/handlers/http.utils";
import { isConfigFlagEnabled } from "@worker/middleware/config.middleware";
import type { HonoEnv } from "@worker/types/hono-env";
import {
  buildCookieOptions,
  buildHostCookieOptions,
  REG_VERIFY_NONCE_COOKIE_BASE,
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
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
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

      const loginResult = await authService.login(
        result.output.email,
        result.output.password,
        resolved.appId,
        ip,
        userAgent,
      );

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

  static async register(c: Context<HonoEnv>): Promise<Response> {
    try {
      const body = await readJsonBody(c);
      const result = v.safeParse(RegisterInputSchema, body);
      if (!result.success) {
        return validationError(c, result.issues[0]?.message ?? "Invalid registration details.");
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

      const registerResult = await c
        .get("authService")
        .register(result.output.email, result.output.password, resolved.appId, resolved.redirect, ip, userAgent);

      // Always emit a nonce cookie (using a non-persisted random decoy when no token was created)
      // so Set-Cookie response headers cannot be used as an account enumeration oracle.
      const nonceCookieName = resolveHostCookieName(REG_VERIFY_NONCE_COOKIE_BASE, config);
      setCookie(
        c,
        nonceCookieName,
        registerResult.browserNonce ?? crypto.randomUUID(),
        buildHostCookieOptions(config, 900),
      );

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

      const config = c.get("config");
      const nonceCookieName = resolveHostCookieName(REG_VERIFY_NONCE_COOKIE_BASE, config);
      const browserNonce = getCookie(c, nonceCookieName)?.trim();
      const { ip, userAgent } = getClientInfo(c);

      const verifyResult = await c
        .get("authService")
        .verifyEmailToken(result.output.token, browserNonce, result.output.password, ip, userAgent);

      if (verifyResult.status === "password_required") {
        const response: ApiResponse<VerifyEmailResultData> = {
          success: true,
          data: {
            status: "password_required",
            message: "For your security, please set your password to complete email verification.",
          },
        };
        return c.json(response, 200);
      }

      deleteCookie(c, nonceCookieName, buildHostCookieOptions(config));

      const response: ApiResponse<VerifyEmailResultData> = {
        success: true,
        data: {
          status: "verified",
          message: "Email verified successfully. You can now sign in.",
        },
      };
      return c.json(response, 200);
    } catch (error: unknown) {
      return handleApiError(c, error);
    }
  }
}
