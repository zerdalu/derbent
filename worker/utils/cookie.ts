import type { DerbentConfig } from "@worker/types/models";
import type { CookieOptions } from "hono/utils/cookie";

export const SESSION_COOKIE_NAME = "derbent_session";
export const TWO_FACTOR_CHALLENGE_COOKIE_BASE = "two_factor_challenge";
export const GITHUB_OAUTH_STATE_COOKIE_BASE = "github_oauth_state";
export const GOOGLE_OAUTH_STATE_COOKIE_BASE = "google_oauth_state";
export const REG_VERIFY_NONCE_COOKIE_BASE = "reg_verify_nonce";

const DEFAULT_MAX_COOKIE_VALUES = 4;
const MAX_COOKIE_HEADER_PAIRS = 64;

/**
 * Applies the RFC 6265bis __Host- prefix in production so sibling subdomains cannot
 * shadow or overwrite host-only cookies via Domain=.root + longer Path cookie tossing.
 */
export function resolveHostCookieName(baseName: string, config: DerbentConfig): string {
  return config.APP_ENV === "production" ? `__Host-${baseName}` : baseName;
}

export function buildCookieOptions(config: DerbentConfig, maxAge?: number): CookieOptions {
  const isProd = config.APP_ENV === "production";

  const options: CookieOptions = {
    path: "/",
    httpOnly: true,
    sameSite: "Lax",
    secure: isProd,
  };

  if (isProd && config.COOKIE_DOMAIN) {
    options.domain = config.COOKIE_DOMAIN;
  }

  if (maxAge !== undefined) {
    options.maxAge = maxAge;
  }

  return options;
}

/**
 * Builds host-only cookie options (omitting Domain, paired with __Host- prefix in production)
 * for OAuth state/PKCE, registration verification nonce, and pre-2FA cookies
 * so sibling subdomains cannot read, shadow, or overwrite them.
 */
export function buildHostCookieOptions(config: DerbentConfig, maxAge?: number): CookieOptions {
  const isProd = config.APP_ENV === "production";

  const options: CookieOptions = {
    path: "/",
    httpOnly: true,
    sameSite: "Lax",
    secure: isProd,
  };

  if (maxAge !== undefined) {
    options.maxAge = maxAge;
  }

  return options;
}

export function parseCookieHeaderAll(
  cookieHeader: string,
  targetName: string,
  maxValues = DEFAULT_MAX_COOKIE_VALUES,
): readonly string[] {
  if (!cookieHeader || maxValues <= 0) {
    return [];
  }

  const values: string[] = [];
  const pairs = cookieHeader.split(";");
  const pairLimit = Math.min(pairs.length, MAX_COOKIE_HEADER_PAIRS);

  for (let i = 0; i < pairLimit; i++) {
    const pair = pairs[i];
    if (!pair) {
      continue;
    }

    const eqIndex = pair.indexOf("=");
    if (eqIndex === -1) {
      continue;
    }

    const rawName = pair.slice(0, eqIndex).trim();
    if (rawName !== targetName) {
      continue;
    }

    const rawValue = pair.slice(eqIndex + 1).trim();
    if (!rawValue) {
      continue;
    }

    let decoded = rawValue;
    try {
      decoded = decodeURIComponent(rawValue);
    } catch {
      decoded = rawValue;
    }

    if (!values.includes(decoded)) {
      values.push(decoded);
      if (values.length >= maxValues) {
        break;
      }
    }
  }

  return values;
}

export function parseCookieHeader(cookieHeader: string, targetName: string): string | null {
  const matches = parseCookieHeaderAll(cookieHeader, targetName, 1);
  return matches[0] ?? null;
}
