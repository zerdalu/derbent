# Derbent Integration Guide (for AI Agents)

This document is the canonical integration reference for AI coding agents working on consuming projects that authenticate users through **Derbent**.

> **Current deployment assumption:** Every consuming application shares the **`example.com`** root domain (e.g. `app.example.com`, `admin.example.com`), while Derbent runs at **`https://derbent.example.com`** in production and **`http://localhost:7777`** (configurable via `devPort` in `derbent.config.json`) in local development.

---

## Quick Facts (Read First)

| Property                       | Production                                                  | Local Development                              |
| :----------------------------- | :---------------------------------------------------------- | :--------------------------------------------- |
| Derbent URL                    | `https://derbent.example.com`                               | `http://localhost:7777`                        |
| Cloudflare Worker Name         | `<worker-name>` (e.g. `acme-derbent`)                       | `<worker-name>`                                |
| Root Cookie Domain             | `.example.com`                                              | Host-only (`localhost`, shared across ports)   |
| Session Cookie Name            | `derbent_session`                                           | `derbent_session`                              |
| Session Format                 | Opaque UUID in KV (24h TTL, **not** JWT)                    | Opaque UUID in KV (24h TTL, **not** JWT)       |
| Session Verification Transport | **Cloudflare Worker RPC** (`DERBENT_SERVICE.verifySession`) | Multi-worker local dev RPC (or dev-gated stub) |
| Admin API Transport            | **Service Binding only** (`DERBENT_SERVICE.adminFetch`)     | `http://localhost:7777/api/admin/*`            |
| User Login / Signup UI         | Hosted by Derbent (top-level browser redirect)              | Hosted by Derbent (top-level browser redirect) |

### Non-Negotiable Rules

1. **Never build login, signup, password reset, or 2FA forms in a consuming app.** Redirect the browser to Derbent's hosted pages instead.
2. **Never call Derbent's `/api/auth/*` endpoints via cross-origin `fetch()` from a consuming app's frontend.** Derbent enforces strict same-origin CSRF checks (`Sec-Fetch-Site: same-origin` and `Origin`).
3. **Never call public HTTP `/verify` or `/api/admin/*` endpoints in production.** Derbent has no public HTTP session-verification route, and `/api/admin/*` returns `404 NOT_FOUND` on the public internet in production. Consuming Cloudflare Workers verify sessions via **Worker RPC** (`DERBENT_SERVICE.verifySession`) and dashboard Workers call `/api/admin/*` via **Service Bindings** (`DERBENT_SERVICE.adminFetch`).
4. **Never parse the session cookie as a JWT or read it via `document.cookie`.** `derbent_session` is an `HttpOnly` opaque session ID stored in Cloudflare KV.
5. **Always key your application's user records on `session.userId` (UUIDv7)**, not solely on `session.email`.
6. **Never rely on Derbent's `allow_signups: 0` for app authorization.** All accounts are global SSO accounts; private/invite-only/admin apps **must** enforce their own authorization checks (allowlist, roles, or `session.data` claims) in the consuming app.

---

## 1. What Derbent Is

**Derbent** is a self-hosted authentication and Single Sign-On (SSO) engine deployed as a Cloudflare Worker (`DerbentWorker extends WorkerEntrypoint`).

Derbent owns:

- All user-facing authentication pages: sign in, sign up, email verification, forgot/reset/change password, passwordless magic links, GitHub and Google OAuth, TOTP 2FA setup/verification, and the account & connected-services dashboard (`/`).
- User identity storage (Cloudflare D1), opaque session state, app catalog cache, and revocation state (Cloudflare KV), rate limiting, brute-force lockouts, email delivery (Cloudflare Queues + Resend), and security audit logs.
- An internal Admin API (`/api/admin/*`, reachable via Service Bindings in production and Bearer-authenticated with `DERBENT_ADMIN_API_KEY`) for registering consuming apps, managing users, toggling global settings (`ALLOW_SIGNUPS`, `ALLOW_LOGINS`), revoking sessions, and reading audit logs.

Consuming projects own:

- Their own product features, UI, database, and domain-specific authorization/roles.
- Redirecting unauthenticated users to Derbent, verifying `derbent_session` via Worker RPC on backend requests, and providing a CSRF-protected `POST /api/logout` route that calls Derbent's RPC and clears `derbent_session` in the browser.

---

## 2. How Derbent Works

### Architecture Overview

```text
Browser (https://<app>.example.com)
  │
  ├── Unauthenticated / Sign-in / Account management
  │     └── Top-level navigation (302 / window.location.assign)
  │           └──► Derbent Hosted UI (https://derbent.example.com/login?app_id=<appId>&redirect=...)
  │                  └── Sets HttpOnly cookie on Domain=.example.com (derbent_session)
  │                  └── Redirects browser back to https://<app>.example.com/...
  │
  └── Authenticated requests (browser automatically sends Cookie header)
        └──► Consuming App Worker (https://<app>.example.com)
               └── Worker RPC via Service Binding (env.DERBENT_SERVICE)
                     ├── verifySession(cookieHeader, appId, clientIp, clientUserAgent)
                     └── logoutSession(cookieHeader)
                           └──► Derbent Worker (<worker-name>) ──► KV (steady state, 0 D1 queries)
```

### Shared-Domain Cookies (`*.example.com`)

Because Derbent and all consuming apps share the `example.com` root domain, authentication uses a first-party cross-subdomain cookie without any OAuth callback or token exchange between apps:

- **Production (`APP_ENV="production"`):** Derbent sets `derbent_session` with:
  ```http
  Path=/; HttpOnly; SameSite=Lax; Secure; Domain=.example.com; Max-Age=86400
  ```
  The browser automatically sends this cookie to `derbent.example.com` and every `*.example.com` consuming app.
- **Local Development (`APP_ENV="development"`):** Derbent sets a host-only `derbent_session` cookie (omitting `Secure` and `Domain`):
  ```http
  Path=/; HttpOnly; SameSite=Lax; Max-Age=86400
  ```
  Browsers scope host-only cookies by hostname, not port, so `http://localhost:7777` and `http://localhost:<your-port>` automatically share cookies **as long as both use `localhost`** (never mix `localhost` and `127.0.0.1`).

### Account Model: Unified Global SSO Accounts

Every consuming app is registered in Derbent's D1 `apps` table with an `id` (e.g. `web`, `docs`, `admin`), `prod_url`, `dev_url`, `allow_signups`, `allow_logins`, and `show_on_dashboard`. The catalog is cached in KV (`derbent_apps_cache`) and isolate memory.

- **Single global account per email:**
  - Every account created in Derbent (via email/password or GitHub/Google OAuth) works across all registered apps whose `allow_logins = 1` (as long as global `ALLOW_LOGINS` is `"true"`).
  - Active sessions are stored in a single `derbent_session` cookie across `COOKIE_DOMAIN`.
- **Global and per-app controls:**
  - Global `ALLOW_LOGINS` and `ALLOW_SIGNUPS` settings act as instance-wide kill switches.
  - Per-app `allow_logins` (`0` or `1`) gates login and `verifySession` for that specific app.
  - Per-app `allow_signups` (`0` or `1`) gates _new account registration_ initiated with `?app_id=<your-app>` (both `/register` and first-time OAuth). **Existing Derbent users can still sign in to your app as long as `allow_logins = 1`**, so private or invite-only apps must implement their own authorization check in the consuming Worker.
  - Per-app `show_on_dashboard` (`0` or `1`) controls whether the app appears in Derbent's `/` service directory. Set `show_on_dashboard: 0` for internal tools (e.g. admin panels or staging apps) that should still authenticate via redirects and RPC without being publicly listed on `/`.

### Session Security & Revocation Behavior

Every `verifySession(...)` call enforces:

1. **Existence & TTL:** Session exists in KV (`session:<uuid>`) and is at most 24 hours old (`86400`s).
2. **Application authorization:** Global `ALLOW_LOGINS` is `"true"` and the requested `appId` exists in `apps` with `allow_logins === 1` (checked via KV-cached `apps` catalog).
3. **User-Agent hijack protection:** `clientUserAgent` must exactly match the `User-Agent` recorded when the session was created. Mismatches return `401` and log a `security_alert_hijack` audit event. Do **not** replace missing `User-Agent` headers with a hardcoded constant string.
4. **IP roaming:** Changing `clientIp` does **not** invalidate the session (to avoid breaking mobile/VPN users), but logs a debounced `security_notice_ip_changed` audit event.
5. **Token-version revocation (`tokenVersion`) & KV Eventual Consistency:** Checked against Cloudflare KV (`user_ver:<userId>`, lazy-populated from D1 on cache miss) so steady-state session verification avoids hitting D1. Password resets/changes, 2FA toggles, `logout-all`, admin session revocations, account locking, and user deletion update `user_ver:<userId>` in KV. **Trade-off:** Because Cloudflare KV is eventually consistent across global edge PoPs, revocations and session deletions can take up to ~60 seconds to propagate globally (in addition to any optional `caches.default` TTL in your Worker).

---

## 3. Step-by-Step Integration Guide

### Step 1: Register Your App in Derbent

Before redirecting users or verifying sessions, the consuming app **must** exist in Derbent's `apps` table. Without registration:

- `verifySession(..., "<appId>", ...)` will fail with `403` (`Logins are currently disabled for this application.`).
- Redirect URLs back to your app will be rejected by Derbent's open-redirect guard and silently fall back to `"/"` (Derbent's dashboard).

In production, register the app through your Admin Dashboard Worker (which connects to Derbent over a Service Binding using `DERBENT_SERVICE.adminFetch(req)` and `DERBENT_ADMIN_API_KEY`), or insert it via D1 SQL (`cf d1 raw <db-id> --sql "..."`; add `--local` for local dev — note `cf d1 query` does not support `--local`).

For local development (`APP_ENV === "development"`), `/api/admin/*` is also exposed on `http://localhost:7777`:

```bash
curl -X POST http://localhost:7777/api/admin/apps \
  -H "Authorization: Bearer $DERBENT_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "my-app",
    "name": "My App",
    "description": "Short description shown on the Derbent dashboard",
    "prod_url": "https://my-app.example.com",
    "dev_url": "http://localhost:5173",
    "allow_signups": 1,
    "allow_logins": 1,
    "show_on_dashboard": 1
  }'
```

Validation rules for app registration:

- `id`: required, matches `/^[a-z0-9-]+$/` (lowercase alphanumeric and dashes only).
- `prod_url`: required valid `https://` URL.
- `dev_url`: required valid `http://` or `https://` URL. Derbent compares the **origin** (`protocol + hostname + port`) of `redirect` parameters against `prod_url` (and also `dev_url` when Derbent runs in `development` mode).
- `allow_signups` / `allow_logins` / `show_on_dashboard`: integer `0` or `1` (each optional on create, defaulting to `1`).
- `icon` (optional): raw SVG string, max 16 KB, sanitized against XSS.

---

### Step 2: Add the Cloudflare Service Binding

Bind your consuming Worker to your deployed Derbent Worker (`cloudflare.workerName` in `derbent.config.json`, e.g. `acme-derbent`).

#### Option A: `cloudflare.config.ts` (`cf` CLI)

```typescript
import { bindings, defineConfig } from "cf/config";

export default defineConfig(({ mode }) => {
  const isDev = mode === "development";

  return {
    worker: {
      name: "my-app",
      // ...
      env: {
        APP_ENV: bindings.text(isDev ? "development" : "production"),
        DERBENT_APP_ID: bindings.text("my-app"),
        DERBENT_BASE_URL: bindings.text(isDev ? "http://localhost:7777" : "https://derbent.example.com"),
        COOKIE_DOMAIN: bindings.text(isDev ? "localhost" : ".example.com"),
        DERBENT_SERVICE: bindings.worker({
          worker: "<worker-name>",
        }),
      },
    },
  };
});
```

#### Option B: `wrangler.jsonc`

```jsonc
{
  "name": "my-app",
  "vars": {
    "APP_ENV": "production",
    "DERBENT_APP_ID": "my-app",
    "DERBENT_BASE_URL": "https://derbent.example.com",
    "COOKIE_DOMAIN": ".example.com",
  },
  "services": [
    {
      "binding": "DERBENT_SERVICE",
      "service": "<worker-name>",
    },
  ],
}
```

---

### Step 3: Add Derbent RPC TypeScript Types

Copy these exact types into your consuming project (e.g. `worker/types/derbent.ts`). They match Derbent's `shared/schemas/auth.ts` and `worker/index.ts`.

```typescript
export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  readonly [key: string]: JsonValue;
}
export type JsonArray = readonly JsonValue[];

export interface DerbentSession<T extends JsonObject = JsonObject> {
  readonly userId: string; // UUIDv7 — use as immutable foreign key in your DB
  readonly email: string; // Normalized lowercase email
  readonly createdAt: number; // Epoch milliseconds
  readonly ip: string; // IP that created the session
  readonly userAgent: string; // User-Agent that created the session
  readonly tokenVersion: number;
  readonly data: T; // Parsed JSON from Derbent users.metadata (snapshotted at login)
}

export type RpcVerifyResult<T extends JsonObject = JsonObject> =
  | {
      readonly ok: true;
      readonly session: DerbentSession<T>;
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403 | 500;
      readonly code: string;
      readonly message: string;
    };

export type RpcLogoutResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403 | 500;
      readonly code: string;
      readonly message: string;
    };

export interface DerbentService {
  verifySession(
    cookieHeader: string,
    appId: string,
    clientIp: string,
    clientUserAgent: string,
  ): Promise<RpcVerifyResult>;
  logoutSession(cookieHeader: string): Promise<RpcLogoutResult>;
  adminFetch(request: Request): Promise<Response>; // Service-Binding-only RPC for Admin Dashboard Workers
  fetch(request: Request): Promise<Response>;
}
```

---

### Step 4: Implement Session Verification (Hono Example)

#### Helper Module (`worker/lib/derbent-auth.ts`)

Extract only `derbent_session` cookies to short-circuit unauthenticated requests and build clean cache keys that won't bust when unrelated cookies (theme, analytics) change. Keeping all matching `derbent_session=...` pairs (rather than taking only the first) lets Derbent evaluate up to 4 candidates if a browser holds both a stale host-only cookie and a domain cookie.

```typescript
import type { DerbentService, DerbentSession, RpcVerifyResult } from "../types/derbent";

export interface DerbentAuthEnv {
  readonly APP_ENV: string;
  readonly DERBENT_APP_ID: string;
  readonly DERBENT_BASE_URL: string;
  readonly COOKIE_DOMAIN: string;
  readonly DERBENT_SERVICE: DerbentService;
}

export type DerbentHostedPath =
  | "/login"
  | "/register"
  | "/magic-link"
  | "/forgot-password"
  | "/"
  | "/change-password"
  | "/2fa/setup";

export function buildDerbentUrl(
  derbentBaseUrl: string,
  path: DerbentHostedPath,
  appId?: string,
  redirectUrl?: string,
): string {
  const url = new URL(path, derbentBaseUrl);
  if (appId) {
    url.searchParams.set("app_id", appId);
  }
  if (redirectUrl) {
    url.searchParams.set("redirect", redirectUrl);
  }
  return url.toString();
}

export function extractDerbentCookies(cookieHeader: string): string {
  if (!cookieHeader) {
    return "";
  }
  const matched: string[] = [];

  for (const part of cookieHeader.split(";")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex === -1) {
      continue;
    }
    const name = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (name === "derbent_session" && value) {
      matched.push(`${name}=${value}`);
    }
  }

  return matched.join("; ");
}

export async function buildCacheKey(
  origin: string,
  appId: string,
  derbentCookies: string,
  userAgent: string,
): Promise<Request> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${derbentCookies}\0${userAgent}`));
  const hash = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const url = new URL(`${origin}/_internal/derbent-session-cache`);
  url.searchParams.set("app_id", appId);
  url.searchParams.set("h", hash);
  return new Request(url.toString());
}

export interface VerifyOptions {
  /** Set to false on sensitive mutations to skip your consuming Worker's local Cache API layer (note KV itself remains eventually consistent for ~60s across PoPs). */
  readonly useEdgeCache?: boolean;
  readonly cacheTtlSeconds?: number;
}

export async function verifyDerbentRequest(
  request: Request,
  env: DerbentAuthEnv,
  options: VerifyOptions = {},
): Promise<RpcVerifyResult> {
  const rawCookie = request.headers.get("Cookie") ?? "";
  const derbentCookies = extractDerbentCookies(rawCookie);

  if (!derbentCookies) {
    return { ok: false, status: 401, code: "UNAUTHORIZED", message: "Unauthorized" };
  }

  const clientUa = (request.headers.get("user-agent") ?? "").trim();
  if (!clientUa) {
    return { ok: false, status: 400, code: "BAD_REQUEST", message: "Missing User-Agent header" };
  }

  const clientIp = (request.headers.get("cf-connecting-ip") ?? "").trim() || "127.0.0.1";
  const useEdgeCache = options.useEdgeCache ?? true;
  const cacheTtlSeconds = options.cacheTtlSeconds ?? 60;

  let cacheKey: Request | null = null;
  if (useEdgeCache && typeof caches !== "undefined") {
    cacheKey = await buildCacheKey(new URL(request.url).origin, env.DERBENT_APP_ID, derbentCookies, clientUa);
    const cached = await caches.default.match(cacheKey);
    if (cached) {
      const session = (await cached.json()) as DerbentSession;
      return { ok: true, session };
    }
  }

  const result = await env.DERBENT_SERVICE.verifySession(derbentCookies, env.DERBENT_APP_ID, clientIp, clientUa);

  if (result.ok && cacheKey && typeof caches !== "undefined") {
    // Do NOT set `private` here: Cloudflare's `caches.default` refuses to store `private` responses.
    // This synthetic response is internal-only (never returned to browsers) and keyed by SHA-256(cookie + UA).
    const cacheResponse = new Response(JSON.stringify(result.session), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": `max-age=${cacheTtlSeconds}`,
      },
    });
    await caches.default.put(cacheKey, cacheResponse);
  }

  return result;
}
```

> **Edge Cache & KV Consistency Notes:**
>
> - Cloudflare's `caches.default` ignores `Vary: Cookie` and refuses to cache responses marked `Cache-Control: private` or carrying `Set-Cookie`. Always encode `SHA-256(derbentCookies + "\0" + userAgent)` into the cache URL and use `Cache-Control: max-age=...` (without `private`) on the internal synthetic cache response.
> - Binding the cache key to `User-Agent` preserves Derbent's hijack protection.
> - Keep `cacheTtlSeconds` short (e.g. `30`–`60` seconds). Passing `{ useEdgeCache: false }` bypasses your Worker's local `caches.default` entry so you read directly from Derbent's KV store (which itself has up to ~60s eventual consistency across remote PoPs).
> - Delete the cache entry during logout (shown in Step 6).

#### Hono Middleware (`worker/middleware/auth.ts`)

```typescript
import type { MiddlewareHandler } from "hono";
import { buildDerbentUrl, verifyDerbentRequest, type DerbentAuthEnv } from "../lib/derbent-auth";
import type { DerbentSession } from "../types/derbent";

export interface AppHonoEnv {
  Bindings: DerbentAuthEnv;
  Variables: {
    session: DerbentSession;
  };
}

/** Protects JSON API routes: returns 400/401/403/500 JSON on failure. */
export const requireAuthApi = (useEdgeCache = true): MiddlewareHandler<AppHonoEnv> => {
  return async (c, next) => {
    const result = await verifyDerbentRequest(c.req.raw, c.env, { useEdgeCache });
    if (!result.ok) {
      return c.json(
        {
          success: false,
          error: { code: result.code, message: result.message },
        },
        result.status,
      );
    }

    c.set("session", result.session);
    await next();
  };
};

/** Protects server-rendered HTML routes: redirects to Derbent only on 401. */
export const requireAuthPage = (): MiddlewareHandler<AppHonoEnv> => {
  return async (c, next) => {
    const result = await verifyDerbentRequest(c.req.raw, c.env, { useEdgeCache: true });
    if (!result.ok) {
      if (result.status === 401) {
        const loginUrl = buildDerbentUrl(c.env.DERBENT_BASE_URL, "/login", c.env.DERBENT_APP_ID, c.req.url);
        return c.redirect(loginUrl, 302);
      }
      return c.text(result.message, result.status);
    }

    c.set("session", result.session);
    await next();
  };
};
```

#### SPA Pattern (`GET /api/me`)

For React/Vite SPAs backed by a Cloudflare Worker, expose a lightweight session endpoint (e.g. `GET /api/me`):

- Return `{ authenticated: true, user: { id: session.userId, email: session.email, data: session.data } }` with `200` when verified.
- Return `401` when unauthenticated (`result.status === 401`), `403` when app/global logins are disabled (`result.status === 403`), and `500`/`503` on transient failures.
- On `401` in the frontend, redirect the browser with `window.location.assign(loginUrl)` where `redirect` is **`window.location.href`** (never `/api/me`), so the user returns to the page they were viewing after sign-in.
- On `403`, display a forbidden / maintenance state instead of redirecting to `/login` (avoiding a redirect loop).

---

### Step 5: Browser Navigation, Hosted Routes & Account Links

Use **top-level browser navigations** (`window.location.assign(...)`, `<a href="...">`, or server `302` redirect) to send users to Derbent.

#### Supported Derbent Hosted Routes

| Purpose                                       | Path               | Query Parameters     | Notes                                                                                                   |
| :-------------------------------------------- | :----------------- | :------------------- | :------------------------------------------------------------------------------------------------------ |
| Sign in (password, OAuth, link to magic link) | `/login`           | `app_id`, `redirect` | After login (and 2FA if enabled), redirects to `redirect`.                                              |
| Create account                                | `/register`        | `app_id`, `redirect` | Registers user and sends verification email.                                                            |
| Passwordless magic link                       | `/magic-link`      | `app_id`, `redirect` | Sends one-time sign-in link and redirects back to `redirect`.                                           |
| Forgot password                               | `/forgot-password` | `app_id`, `redirect` | Optional context preserved for returning to sign in; sends reset email.                                 |
| Account & Connected Services Dashboard        | `/`                | None                 | Shows the active account session (sign out / all devices, 2FA & password links) and visible apps (`1`). |
| Change password                               | `/change-password` | None                 | Requires active `derbent_session` cookie; shows an info notice for OAuth-only accounts.                 |
| Two-Factor Authentication (2FA)               | `/2fa/setup`       | None                 | Requires active `derbent_session` cookie; enables or disables TOTP 2FA.                                 |

> **Important:** The query parameter name on Derbent's hosted pages is **`app_id`** (snake_case), **not** `appId` or `app`.
>
> Example:
>
> ```text
> https://derbent.example.com/login?app_id=my-app&redirect=https%3A%2F%2Fmy-app.example.com%2Fdashboard
> ```
>
> Always pass a full absolute URL (matching your app's registered `prod_url` or `dev_url` origin) for `redirect`. Relative paths like `/dashboard` resolve on `derbent.example.com`, not on your consuming app.

#### Recommended Account Menu Links in Consuming Apps

In your consuming app's user profile/settings menu:

- **Account & Services:** `<a href="https://derbent.example.com/">Manage account</a>`
- **Change Password:** `<a href="https://derbent.example.com/change-password">Change password</a>`
- **Two-Factor Auth:** `<a href="https://derbent.example.com/2fa/setup">2FA settings</a>`
- **Sign Out:** Call your own app's `POST /api/logout` endpoint via `fetch("/api/logout", { method: "POST" })`, then redirect/reload the page (never call Derbent's `/api/auth/logout` cross-origin).

---

### Step 6: Implement Logout Properly (CSRF + RPC + Cookie Deletion)

Calling `DERBENT_SERVICE.logoutSession(...)` deletes the session from Derbent's KV store and writes a `logout` audit log, **but Worker RPC cannot emit `Set-Cookie` headers to the browser**. Your consuming app's `POST /api/logout` handler must verify same-origin CSRF headers, call `logoutSession`, purge any edge cache entry, and clear `derbent_session` with matching cookie attributes.

```typescript
import type { Context } from "hono";
import { deleteCookie } from "hono/cookie";
import { buildCacheKey, extractDerbentCookies } from "../lib/derbent-auth";
import type { AppHonoEnv } from "../middleware/auth";

export async function handleLogout(c: Context<AppHonoEnv>): Promise<Response> {
  // 0. Same-origin CSRF protection (never expose logout as GET)
  const isProd = c.env.APP_ENV === "production";
  const requestOrigin = new URL(c.req.url).origin;
  const fetchSite = c.req.header("Sec-Fetch-Site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return c.json({ success: false, error: { code: "FORBIDDEN", message: "Cross-origin logout forbidden." } }, 403);
  }

  const origin = c.req.header("Origin");
  const referer = c.req.header("Referer");
  if (origin && origin !== requestOrigin) {
    return c.json({ success: false, error: { code: "FORBIDDEN", message: "Invalid request origin." } }, 403);
  }
  if (!origin && referer) {
    let refererOrigin = "";
    try {
      refererOrigin = new URL(referer).origin;
    } catch {
      refererOrigin = "";
    }
    if (refererOrigin !== requestOrigin) {
      return c.json({ success: false, error: { code: "FORBIDDEN", message: "Invalid request referer." } }, 403);
    }
  }
  if (isProd && !origin && !referer && fetchSite !== "same-origin") {
    return c.json({ success: false, error: { code: "FORBIDDEN", message: "Missing request origin context." } }, 403);
  }

  const cookieHeader = c.req.header("Cookie") ?? "";
  const derbentCookies = extractDerbentCookies(cookieHeader);

  // 1. Revoke session in Derbent KV (ignore 401 if already expired/missing)
  if (derbentCookies) {
    const rpcResult = await c.env.DERBENT_SERVICE.logoutSession(derbentCookies);
    if (!rpcResult.ok && rpcResult.status !== 401) {
      return c.json({ success: false, error: { code: rpcResult.code, message: rpcResult.message } }, rpcResult.status);
    }

    // 2. Purge edge cache entry if your app caches verifySession results
    const clientUa = (c.req.header("user-agent") ?? "").trim();
    if (clientUa && typeof caches !== "undefined") {
      const cacheKey = await buildCacheKey(requestOrigin, c.env.DERBENT_APP_ID, derbentCookies, clientUa);
      await caches.default.delete(cacheKey);
    }
  }

  // 3. Clear both host-only and domain-scoped cookies so stale cookies cannot linger
  const baseClearOptions = {
    path: "/",
    httpOnly: true,
    sameSite: "Lax" as const,
    secure: isProd,
  };

  deleteCookie(c, "derbent_session", baseClearOptions);
  if (isProd && c.env.COOKIE_DOMAIN) {
    deleteCookie(c, "derbent_session", { ...baseClearOptions, domain: c.env.COOKIE_DOMAIN });
  }

  return c.json({ success: true }, 200);
}
```

> **Cookie Deletion Gotcha:** In production, Derbent sets `derbent_session` with `Domain=.example.com`. If your `deleteCookie(...)` call omits `domain: ".example.com"`, the browser treats it as a different (host-only) cookie and **will not delete** the `.example.com` cookie.
>
> **SSO Logout Behavior:** Deleting `derbent_session` signs the user out across all `*.example.com` apps. Always protect `POST /api/logout` against CSRF and never expose logout on `GET`.

---

### Step 7: Storing User Data & Authorization in Your App

- **Primary key:** Always store `session.userId` (UUIDv7) as the stable user identifier in your database.
- **Email:** Treat `session.email` as a display/contact attribute synced from the session, not the sole primary key.
- **Authorization:** Because every Derbent user has one global SSO account, your consuming app owns app-level authorization (roles, org membership, admin allowlists, or invite gating). Never assume that `allow_signups: 0` on your app prevents existing Derbent users from authenticating.
- **Metadata (`session.data`):** Derbent includes `users.metadata` (up to 8 KB JSON object, editable via `PATCH /api/admin/users/:id`) in `session.data`.
  - **Initial shape:** `{}` for email/password accounts; `{ "provider": "github" | "google" }` initially for OAuth-created accounts (admins may replace or extend `metadata`, so treat `provider` as optional).
  - **Snapshot caveat:** `session.data` is **snapshotted when the session is created**. Updating `users.metadata` via the Admin API increments `token_version` and updates KV (`user_ver:<userId>`), invalidating old sessions after KV propagation (~60s) so the user re-authenticates with fresh metadata.
  - For dynamic per-app roles, subscriptions, or profile settings that change frequently, store them in your consuming app's own database keyed by `session.userId`.

---

## 4. Local Development Setup

### Host & Cookie Rules

- Derbent runs locally on **`http://localhost:7777`** by default (configured via `devPort` in `derbent.config.json`).
- Run your consuming app on **`http://localhost:<port>`** (e.g. `http://localhost:5173` or `http://localhost:8787`).
- **Always use `localhost` for both apps.** Do not access one on `localhost` and the other on `127.0.0.1` — browsers treat them as different hosts and will not share cookies.
- Make sure your app's `dev_url` (e.g. `http://localhost:5173`) is registered in Derbent's local D1 `apps` table so redirects back from `http://localhost:7777/login` work.

### Local Service Binding RPC

Cloudflare Service Bindings only connect across workers running inside the **same** local dev runtime (Miniflare / Wrangler multi-worker session or `@cloudflare/vite-plugin` auxiliary workers). Two completely separate `cf dev` / `wrangler dev` processes cannot invoke each other's RPC methods directly.

Choose one of these local development workflows:

1. **Multi-worker local dev (recommended when testing real auth end-to-end):**
   - Run your consuming worker alongside Derbent in the same Wrangler/Vite multi-worker dev configuration so `env.DERBENT_SERVICE` resolves to the live local Derbent worker.
2. **Dev-only fallback (when developing your app standalone without running Derbent):**
   - Gate a mock session strictly on `env.APP_ENV === "development"` (and an explicit opt-in flag such as `DEV_MOCK_AUTH === "true"`).
   - Never fall back to mock auth when `APP_ENV !== "development"` or when `DERBENT_SERVICE` returns a legitimate `401`/`403`.

---

## 5. Worker RPC Reference

### `verifySession(cookieHeader, appId, clientIp, clientUserAgent)`

| Parameter         | Type     | Required | Description                                                              |
| :---------------- | :------- | :------- | :----------------------------------------------------------------------- |
| `cookieHeader`    | `string` | Yes      | Raw `Cookie` header (or filtered `derbent_session` string).              |
| `appId`           | `string` | Yes      | Your registered Derbent app ID (non-empty).                              |
| `clientIp`        | `string` | Yes      | `cf-connecting-ip` header (falls back to `"127.0.0.1"` if empty).        |
| `clientUserAgent` | `string` | Yes      | Exact `user-agent` header from the incoming browser request (non-empty). |

#### Return Value (`RpcVerifyResult`)

- **Success:**
  ```json
  {
    "ok": true,
    "session": {
      "userId": "0195c0a2-7b2a-7c81-9d4f-123456789abc",
      "email": "user@example.com",
      "createdAt": 1764740000000,
      "ip": "203.0.113.42",
      "userAgent": "Mozilla/5.0 ...",
      "tokenVersion": 1,
      "data": {}
    }
  }
  ```
- **Failure:**
  ```json
  {
    "ok": false,
    "status": 401,
    "code": "UNAUTHORIZED",
    "message": "Session expired (Revoked)"
  }
  ```

#### Failure Status Handling

| Status | `code`           | Meaning                                                                                          | Recommended App Action                                                                             |
| :----- | :--------------- | :----------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------- |
| `400`  | `BAD_REQUEST`    | Missing `appId` or missing `clientUserAgent`                                                     | Return `400` to client; verify your Worker forwards `user-agent`.                                  |
| `401`  | `UNAUTHORIZED`   | No cookie, unknown/expired/revoked session, locked/deleted user, or `User-Agent` mismatch        | Treat user as unauthenticated (`401` on API routes, redirect to Derbent `/login` on page routes).  |
| `403`  | `FORBIDDEN`      | Global `ALLOW_LOGINS` is `"false"`, `appId` is not registered in `apps`, or `allow_logins === 0` | Show a forbidden / access-disabled error; do **not** create an infinite redirect loop to `/login`. |
| `500`  | `INTERNAL_ERROR` | Unexpected Derbent internal error                                                                | Return `500`/`503`; do not clear user cookies or treat as logged out permanently.                  |

### `logoutSession(cookieHeader)`

| Parameter      | Type     | Required | Description                                                 |
| :------------- | :------- | :------- | :---------------------------------------------------------- |
| `cookieHeader` | `string` | Yes      | Raw `Cookie` header (or filtered `derbent_session` string). |

Returns `{ ok: true }` if any matching `derbent_session` was found and deleted in KV, or `{ ok: false, status: 401 | 500, code, message }` (typed as `RpcLogoutResult`). Note that `status: 401` (`Unauthorized` / `Session not found`) simply means the cookie is missing, expired, or already revoked — still clear `derbent_session` in the browser.

---

## 6. Optional: Calling Derbent's Admin API from a Dashboard Worker

Most consuming apps only need `verifySession` and `logoutSession`. If you are building the internal Admin Dashboard Worker that manages apps, users, settings, or audit logs, `/api/admin/*` is **hidden from the public internet in production** (`404 NOT_FOUND` on `derbent.example.com`) and must be accessed via a Cloudflare Service Binding (`DERBENT_SERVICE.adminFetch(request)`):

- **Authentication:** `Authorization: Bearer <DERBENT_ADMIN_API_KEY>` (keep `DERBENT_ADMIN_API_KEY` strictly server-side as a Worker secret; never expose it to browsers).
- **Caller Attribution Headers:** Forward `x-admin-client-ip` and `x-admin-user-agent` from your dashboard Worker so Derbent records the admin operator's real IP and User-Agent in `audit_logs`.
- **Response envelope:** All `/api/admin/*` endpoints return:
  - Success: `{ "success": true, "data": ... }`
  - Error: `{ "success": false, "error": { "code": "...", "message": "..." } }`
- See `docs/ADMIN.md` for full endpoint schemas and examples.

---

## 7. Common Pitfalls & Anti-Patterns (Checklist for AI Agents)

- **Calling `https://derbent.example.com/api/verify` or `https://derbent.example.com/api/admin/*` over public HTTP:** Neither is exposed publicly in production. Use `env.DERBENT_SERVICE.verifySession(...)` for session checks and `env.DERBENT_SERVICE.adminFetch(...)` for admin calls.
- **Calling `POST https://derbent.example.com/api/auth/login` or `/api/auth/logout` via browser `fetch()`:** Blocked by Derbent's same-origin CSRF middleware. Use top-level redirects for login/account flows and your own CSRF-protected `POST /api/logout` + `logoutSession` RPC for logout.
- **Treating `allow_signups: 0` as app access control:** It only blocks new account signups initiated from your app; existing Derbent accounts can still log in. Enforce app-specific roles or allowlists in your consuming Worker.
- **Redirecting with `appId=...` instead of `app_id=...`:** Derbent's SPA reads `app_id` from the query string; passing `appId` omits the app context.
- **Redirecting with a relative path like `redirect=/dashboard` or to `/api/me`:** Relative redirects resolve on `derbent.example.com`, and redirecting to `/api/me` lands the user on raw JSON. Always pass the full frontend page URL (`https://my-app.example.com/dashboard` or `window.location.href`).
- **Forgetting to register `prod_url` / `dev_url` in Derbent's `apps` table:** Causes `403` on `verifySession` and causes redirects to silently fall back to Derbent's `/`.
- **Redirect loop on `403`:** Only redirect to `/login` on `401`. If `verifySession` returns `403` (global/app logins disabled or unregistered `appId`), render an error page instead of redirecting back to Derbent.
- **Fabricating a fallback `User-Agent` when missing:** Breaks Derbent's hijack protection. Forward the exact `user-agent` header and return `400` if absent.
- **Forgetting `domain: ".example.com"` when deleting `derbent_session` in production:** Leaves the browser logged in even after KV revocation, or causes stale cookies to persist.
- **Caching `verifySession` in `caches.default` without hashing `Cookie` + `User-Agent`:** Leaks sessions across users or bypasses `User-Agent` hijack checks because Cloudflare Cache API ignores `Vary: Cookie`.
- **Mixing `localhost` and `127.0.0.1` in local dev:** Prevents cookie sharing between Derbent (`http://localhost:7777`) and your consuming app.
