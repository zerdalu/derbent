import { getActiveSession } from "@worker/handlers/http.utils";
import { AppError } from "@worker/types/errors";
import type { HonoEnv } from "@worker/types/hono-env";
import {
  buildCookieOptions,
  buildHostCookieOptions,
  GITHUB_OAUTH_STATE_COOKIE_BASE,
  GOOGLE_OAUTH_STATE_COOKIE_BASE,
  resolveHostCookieName,
  SESSION_COOKIE_NAME,
  TWO_FACTOR_CHALLENGE_COOKIE_BASE,
} from "@worker/utils/cookie";
import {
  computePkceChallenge,
  constantTimeEqual,
  decodeBase64UrlUtf8,
  encodeBase64UrlUtf8,
  generatePkceVerifier,
} from "@worker/utils/crypto";
import {
  clearCurrentSessions,
  getClientInfo,
  resolveAllowedOriginsForApp,
  resolveTargetApp,
} from "@worker/utils/runtime";
import { sanitizeRedirect } from "@worker/utils/url";
import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import * as v from "valibot";

const OAUTH_FETCH_TIMEOUT_MS = 10000;

const OAuthStateSchema = v.object({
  appId: v.optional(v.nullable(v.string()), null),
  redirect: v.optional(v.string(), "/"),
  nonce: v.string(),
});

type OAuthState = v.InferOutput<typeof OAuthStateSchema>;

const GitHubTokenResponseSchema = v.object({
  access_token: v.string(),
  token_type: v.optional(v.string()),
  scope: v.optional(v.string()),
});

const GitHubUserResponseSchema = v.object({
  id: v.pipe(v.number(), v.integer(), v.minValue(1)),
});

const GitHubEmailsResponseSchema = v.array(
  v.object({
    email: v.pipe(v.string(), v.email()),
    primary: v.boolean(),
    verified: v.boolean(),
  }),
);

const GoogleTokenResponseSchema = v.object({
  access_token: v.string(),
  token_type: v.optional(v.string()),
  expires_in: v.optional(v.number()),
  scope: v.optional(v.string()),
  id_token: v.optional(v.string()),
});

const GoogleOidcUserInfoSchema = v.object({
  sub: v.pipe(v.string(), v.minLength(1)),
  email: v.pipe(v.string(), v.email()),
  email_verified: v.boolean(),
  name: v.optional(v.string()),
  picture: v.optional(v.string()),
});

function buildRedirectQuery(redirect: string, appId: string | null, error?: string): string {
  const params = new URLSearchParams();
  if (appId) {
    params.set("app_id", appId);
  }
  params.set("redirect", redirect);
  if (error) {
    params.set("error", error);
  }
  return params.toString();
}

function decodeOAuthState(c: Context<HonoEnv>, rawState: string | undefined): OAuthState {
  const fallback: OAuthState = { appId: null, redirect: "/", nonce: "" };
  if (!rawState) {
    return fallback;
  }

  try {
    const decodedJson = decodeBase64UrlUtf8(rawState);
    const parsed: unknown = JSON.parse(decodedJson);
    const result = v.safeParse(OAuthStateSchema, parsed);
    return result.success ? result.output : fallback;
  } catch (error: unknown) {
    if (error instanceof Error) {
      c.get("logger").warn(`Failed to parse OAuth state: ${error.message}`);
    }
    return fallback;
  }
}

function resolveOAuthErrorCode(error: unknown, provider: "github" | "google"): string {
  if (error instanceof AppError) {
    if (error.status === 409) {
      return "account_conflict";
    }
    if (error.status === 403) {
      const lower = error.message.toLowerCase();
      if (lower.includes("locked")) {
        return "account_locked";
      }
      if (lower.includes("registration")) {
        return "signups_disabled";
      }
      if (lower.includes("login")) {
        return "logins_disabled";
      }
    }
  }
  return `${provider}_failed`;
}

export class OAuthHandler {
  static async handleGitHubLogin(c: Context<HonoEnv>): Promise<Response> {
    const config = c.get("config");
    const resolved = await resolveTargetApp(c.get("appRepo"), config, c.req.query("app_id"), c.req.query("redirect"));

    if (!resolved.allowLogins) {
      return c.redirect(`/login?${buildRedirectQuery(resolved.redirect, resolved.appId, "logins_disabled")}`);
    }

    if (!config.GITHUB_CLIENT_ID || !config.GITHUB_CLIENT_SECRET) {
      return c.redirect(`/login?${buildRedirectQuery(resolved.redirect, resolved.appId, "github_not_configured")}`);
    }

    let linkUserId: string | null = null;
    if (c.req.query("intent") === "link") {
      const active = await getActiveSession(c);
      if (!active) {
        return c.redirect(`/login?${buildRedirectQuery(resolved.redirect, resolved.appId, "github_failed")}`);
      }
      linkUserId = active.session.userId;
    }

    const cookieToken = crypto.randomUUID();
    const nonce = crypto.randomUUID();
    const codeVerifier = generatePkceVerifier();
    const codeChallenge = await computePkceChallenge(codeVerifier);

    await c.get("tokenRepo").saveOAuthStateToken(
      "github",
      cookieToken,
      {
        nonce,
        codeVerifier,
        appId: resolved.appId,
        redirect: resolved.redirect,
        linkUserId,
      },
      600,
    );

    const cookieName = resolveHostCookieName(GITHUB_OAUTH_STATE_COOKIE_BASE, config);
    setCookie(c, cookieName, cookieToken, buildHostCookieOptions(config, 600));

    const state = encodeBase64UrlUtf8(JSON.stringify({ appId: resolved.appId, redirect: resolved.redirect, nonce }));
    const redirectUri = `${config.BASE_URL.replace(/\/+$/, "")}/auth/github/callback`;
    const authParams = new URLSearchParams({
      client_id: config.GITHUB_CLIENT_ID,
      redirect_uri: redirectUri,
      scope: "user:email",
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    }).toString();

    return c.redirect(`https://github.com/login/oauth/authorize?${authParams}`);
  }

  static async handleGitHubCallback(c: Context<HonoEnv>): Promise<Response> {
    const config = c.get("config");
    const appRepo = c.get("appRepo");
    const code = c.req.query("code");
    const state = c.req.query("state");
    const { ip, userAgent } = getClientInfo(c);

    const cookieName = resolveHostCookieName(GITHUB_OAUTH_STATE_COOKIE_BASE, config);
    const rawCookieToken = getCookie(c, cookieName)?.trim();
    deleteCookie(c, cookieName, buildHostCookieOptions(config));

    const storedState = rawCookieToken
      ? await c.get("tokenRepo").consumeOAuthStateToken("github", rawCookieToken)
      : null;

    const parsedState = decodeOAuthState(c, state);
    const appId = storedState ? storedState.appId : parsedState.appId?.trim() || null;
    const candidateRedirect = storedState ? storedState.redirect : parsedState.redirect;

    let allowedOrigins: readonly string[];
    if (appId !== null) {
      const targetApp = await appRepo.findById(appId);
      allowedOrigins = targetApp ? await resolveAllowedOriginsForApp(appRepo, targetApp, config.APP_ENV) : [];
    } else {
      allowedOrigins = await resolveAllowedOriginsForApp(appRepo, null, config.APP_ENV, config.BASE_URL);
    }
    const redirect = sanitizeRedirect(candidateRedirect, allowedOrigins);

    if (!config.GITHUB_CLIENT_ID || !config.GITHUB_CLIENT_SECRET) {
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId, "github_not_configured")}`);
    }

    if (!code || !state) {
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId)}`);
    }

    const isNonceValid =
      Boolean(storedState && parsedState.nonce) &&
      (await constantTimeEqual(storedState?.nonce ?? "", parsedState.nonce));

    if (!isNonceValid || !storedState) {
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId, "github_failed")}`);
    }

    if (storedState.linkUserId !== null) {
      const active = await getActiveSession(c);
      if (!active || active.session.userId !== storedState.linkUserId) {
        return c.redirect(`/login?${buildRedirectQuery(redirect, appId, "github_failed")}`);
      }
    }

    try {
      const redirectUri = `${config.BASE_URL.replace(/\/+$/, "")}/auth/github/callback`;
      const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          client_id: config.GITHUB_CLIENT_ID,
          client_secret: config.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: redirectUri,
          code_verifier: storedState.codeVerifier,
        }),
        signal: AbortSignal.timeout(OAUTH_FETCH_TIMEOUT_MS),
      });

      if (!tokenRes.ok) {
        throw new AppError(`GitHub token exchange failed with status ${tokenRes.status}`, 401);
      }

      const rawTokenData: unknown = await tokenRes.json();
      const tokenResult = v.safeParse(GitHubTokenResponseSchema, rawTokenData);
      if (!tokenResult.success || !tokenResult.output.access_token) {
        throw new AppError("GitHub token exchange failed", 401);
      }

      const githubHeaders = {
        Authorization: `Bearer ${tokenResult.output.access_token}`,
        "User-Agent": "Derbent-Auth",
        Accept: "application/json",
      };

      const [userRes, emailRes] = await Promise.all([
        fetch("https://api.github.com/user", {
          headers: githubHeaders,
          signal: AbortSignal.timeout(OAUTH_FETCH_TIMEOUT_MS),
        }),
        fetch("https://api.github.com/user/emails", {
          headers: githubHeaders,
          signal: AbortSignal.timeout(OAUTH_FETCH_TIMEOUT_MS),
        }),
      ]);

      if (!userRes.ok) {
        throw new AppError(`GitHub user lookup failed with status ${userRes.status}`, 502);
      }
      if (!emailRes.ok) {
        throw new AppError(`GitHub email lookup failed with status ${emailRes.status}`, 502);
      }

      const [rawUser, rawEmails]: [unknown, unknown] = await Promise.all([userRes.json(), emailRes.json()]);
      const userResult = v.safeParse(GitHubUserResponseSchema, rawUser);
      if (!userResult.success) {
        throw new AppError("Failed to parse GitHub user response", 500);
      }

      const emailsResult = v.safeParse(GitHubEmailsResponseSchema, rawEmails);
      if (!emailsResult.success) {
        throw new AppError("Failed to parse GitHub email response", 500);
      }

      const verifiedPrimary = emailsResult.output.find((entry) => entry.primary && entry.verified);
      if (!verifiedPrimary) {
        throw new AppError("No verified primary email found on GitHub account", 400);
      }

      const loginResult = await c
        .get("authService")
        .loginWithOAuth(
          verifiedPrimary.email,
          "github",
          String(userResult.output.id),
          appId,
          ip,
          userAgent,
          storedState.linkUserId,
        );

      if (loginResult.requires2FA) {
        const challengeCookieName = resolveHostCookieName(TWO_FACTOR_CHALLENGE_COOKIE_BASE, config);
        setCookie(c, challengeCookieName, loginResult.twoFactorToken, buildHostCookieOptions(config, 300));
        return c.redirect(`/2fa/verify?${buildRedirectQuery(redirect, appId)}`);
      }

      await clearCurrentSessions(c);
      setCookie(c, SESSION_COOKIE_NAME, loginResult.sessionId, buildCookieOptions(config, 86400));

      return c.redirect(redirect);
    } catch (error: unknown) {
      if (error instanceof AppError && error.status < 500) {
        c.get("logger").warn(`GitHub authentication rejected: ${error.message}`);
      } else if (error instanceof Error) {
        c.get("logger").error(`GitHub authentication callback error: ${error.message}`, error);
      }
      const errorCode = resolveOAuthErrorCode(error, "github");
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId, errorCode)}`);
    }
  }

  static async handleGoogleLogin(c: Context<HonoEnv>): Promise<Response> {
    const config = c.get("config");
    const resolved = await resolveTargetApp(c.get("appRepo"), config, c.req.query("app_id"), c.req.query("redirect"));

    if (!resolved.allowLogins) {
      return c.redirect(`/login?${buildRedirectQuery(resolved.redirect, resolved.appId, "logins_disabled")}`);
    }

    if (!config.GOOGLE_CLIENT_ID || !config.GOOGLE_CLIENT_SECRET) {
      return c.redirect(`/login?${buildRedirectQuery(resolved.redirect, resolved.appId, "google_not_configured")}`);
    }

    let linkUserId: string | null = null;
    if (c.req.query("intent") === "link") {
      const active = await getActiveSession(c);
      if (!active) {
        return c.redirect(`/login?${buildRedirectQuery(resolved.redirect, resolved.appId, "google_failed")}`);
      }
      linkUserId = active.session.userId;
    }

    const cookieToken = crypto.randomUUID();
    const nonce = crypto.randomUUID();
    const codeVerifier = generatePkceVerifier();
    const codeChallenge = await computePkceChallenge(codeVerifier);

    await c.get("tokenRepo").saveOAuthStateToken(
      "google",
      cookieToken,
      {
        nonce,
        codeVerifier,
        appId: resolved.appId,
        redirect: resolved.redirect,
        linkUserId,
      },
      600,
    );

    const cookieName = resolveHostCookieName(GOOGLE_OAUTH_STATE_COOKIE_BASE, config);
    setCookie(c, cookieName, cookieToken, buildHostCookieOptions(config, 600));

    const state = encodeBase64UrlUtf8(JSON.stringify({ appId: resolved.appId, redirect: resolved.redirect, nonce }));
    const redirectUri = `${config.BASE_URL.replace(/\/+$/, "")}/auth/google/callback`;
    const authParams = new URLSearchParams({
      client_id: config.GOOGLE_CLIENT_ID,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid email profile",
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    }).toString();

    return c.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${authParams}`);
  }

  static async handleGoogleCallback(c: Context<HonoEnv>): Promise<Response> {
    const config = c.get("config");
    const appRepo = c.get("appRepo");
    const code = c.req.query("code");
    const state = c.req.query("state");
    const { ip, userAgent } = getClientInfo(c);

    const cookieName = resolveHostCookieName(GOOGLE_OAUTH_STATE_COOKIE_BASE, config);
    const rawCookieToken = getCookie(c, cookieName)?.trim();
    deleteCookie(c, cookieName, buildHostCookieOptions(config));

    const storedState = rawCookieToken
      ? await c.get("tokenRepo").consumeOAuthStateToken("google", rawCookieToken)
      : null;

    const parsedState = decodeOAuthState(c, state);
    const appId = storedState ? storedState.appId : parsedState.appId?.trim() || null;
    const candidateRedirect = storedState ? storedState.redirect : parsedState.redirect;

    let allowedOrigins: readonly string[];
    if (appId !== null) {
      const targetApp = await appRepo.findById(appId);
      allowedOrigins = targetApp ? await resolveAllowedOriginsForApp(appRepo, targetApp, config.APP_ENV) : [];
    } else {
      allowedOrigins = await resolveAllowedOriginsForApp(appRepo, null, config.APP_ENV, config.BASE_URL);
    }
    const redirect = sanitizeRedirect(candidateRedirect, allowedOrigins);

    if (!config.GOOGLE_CLIENT_ID || !config.GOOGLE_CLIENT_SECRET) {
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId, "google_not_configured")}`);
    }

    if (!code || !state) {
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId)}`);
    }

    const isNonceValid =
      Boolean(storedState && parsedState.nonce) &&
      (await constantTimeEqual(storedState?.nonce ?? "", parsedState.nonce));

    if (!isNonceValid || !storedState) {
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId, "google_failed")}`);
    }

    if (storedState.linkUserId !== null) {
      const active = await getActiveSession(c);
      if (!active || active.session.userId !== storedState.linkUserId) {
        return c.redirect(`/login?${buildRedirectQuery(redirect, appId, "google_failed")}`);
      }
    }

    try {
      const redirectUri = `${config.BASE_URL.replace(/\/+$/, "")}/auth/google/callback`;
      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: config.GOOGLE_CLIENT_ID,
          client_secret: config.GOOGLE_CLIENT_SECRET,
          code,
          grant_type: "authorization_code",
          redirect_uri: redirectUri,
          code_verifier: storedState.codeVerifier,
        }).toString(),
        signal: AbortSignal.timeout(OAUTH_FETCH_TIMEOUT_MS),
      });

      if (!tokenRes.ok) {
        throw new AppError(`Google token exchange failed with status ${tokenRes.status}`, 401);
      }

      const rawTokenData: unknown = await tokenRes.json();
      const tokenResult = v.safeParse(GoogleTokenResponseSchema, rawTokenData);
      if (!tokenResult.success || !tokenResult.output.access_token) {
        throw new AppError("Google token exchange failed", 401);
      }

      const userRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { Authorization: `Bearer ${tokenResult.output.access_token}` },
        signal: AbortSignal.timeout(OAUTH_FETCH_TIMEOUT_MS),
      });

      if (!userRes.ok) {
        throw new AppError(`Google userinfo lookup failed with status ${userRes.status}`, 502);
      }

      const rawUserData: unknown = await userRes.json();
      const userResult = v.safeParse(GoogleOidcUserInfoSchema, rawUserData);
      if (!userResult.success) {
        throw new AppError("Failed to parse Google user response", 500);
      }

      if (!userResult.output.email_verified) {
        throw new AppError("Google email is not verified", 400);
      }

      const loginResult = await c
        .get("authService")
        .loginWithOAuth(
          userResult.output.email,
          "google",
          userResult.output.sub,
          appId,
          ip,
          userAgent,
          storedState.linkUserId,
        );

      if (loginResult.requires2FA) {
        const challengeCookieName = resolveHostCookieName(TWO_FACTOR_CHALLENGE_COOKIE_BASE, config);
        setCookie(c, challengeCookieName, loginResult.twoFactorToken, buildHostCookieOptions(config, 300));
        return c.redirect(`/2fa/verify?${buildRedirectQuery(redirect, appId)}`);
      }

      await clearCurrentSessions(c);
      setCookie(c, SESSION_COOKIE_NAME, loginResult.sessionId, buildCookieOptions(config, 86400));

      return c.redirect(redirect);
    } catch (error: unknown) {
      if (error instanceof AppError && error.status < 500) {
        c.get("logger").warn(`Google authentication rejected: ${error.message}`);
      } else if (error instanceof Error) {
        c.get("logger").error(`Google authentication callback error: ${error.message}`, error);
      }
      const errorCode = resolveOAuthErrorCode(error, "google");
      return c.redirect(`/login?${buildRedirectQuery(redirect, appId, errorCode)}`);
    }
  }
}
