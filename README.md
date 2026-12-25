# Derbent Auth Engine

Self-hosted authentication and SSO engine for Cloudflare Workers, powered by React, Hono, D1, KV, and Worker RPC.

- Single unified cross-subdomain SSO account per email across all connected apps (with per-app login/signup gating and optional dashboard hiding)
- Email/password, Magic Link, GitHub OAuth, and Google OAuth login
- TOTP Two-Factor Authentication (2FA) with QR setup, HKDF AES-GCM at-rest secret encryption, `HttpOnly` pre-2FA challenge cookies, and replay protection
- Stateful opaque sessions in KV (no JWTs) with User-Agent hijack protection and cached edge app verification
- Pure Cloudflare Worker RPC for consuming Workers (`verifySession`, `logoutSession`, and Service-Binding-only `adminFetch`)
- Audit logging with caller attribution, scheduled chunked retention pruning, and async email queue delivery
- React 19 + Base UI + Tailwind CSS v4 SPA backed by `/api/*` JSON endpoints and hardened CSP/HSTS headers

```text
Browser / SPA (React + Base UI)
  │
  ▼
Derbent Worker (/api/auth/*, /auth/*) ──► D1 (users, apps, settings, audit_logs, auth_tokens, auth_counters)
  ▲                                    ├── KV (sessions, token versions, apps cache, encrypted config cache)
  │                                    ├── Rate Limiting (AUTH_LIMITER)
  │                                    └── Queue (derbent-email-queue ──► Resend)
Worker RPC / Service Binding (WorkerEntrypoint)
  ├── Consuming App Worker ──► verifySession / logoutSession (+ optional Cloudflare Cache API)
  └── Admin Dashboard Worker ──► adminFetch (/api/admin/* — hidden from public internet)
```

---

## Project Structure

- `shared/` — Valibot schemas and TypeScript contracts (`ApiResponse<T>`, auth & admin DTOs, SVG sanitizer)
- `worker/` — Cloudflare Worker (`DerbentWorker extends WorkerEntrypoint`), Hono API handlers, services, repositories, and middleware
- `src/` — React 19 SPA pages, History-API router, API client, QR generator, and theme state
- `ui/` — Base UI + Tailwind CSS v4 design system primitives
- `migrations/` — D1 SQL schema migrations (`0001_init.sql`, `0002_oauth_identities.sql`)
- `db/` — Database reset and seed SQL scripts (`reset.sql`, `seed-apps.sql`)

---

## Getting Started

### 1. Install Dependencies

```bash
pnpm install
```

### 2. Configure Cloudflare Resources

Update `cloudflare.config.ts` with your D1 database, KV namespace, Queue (`derbent-email-queue`), and custom domain settings, then generate Worker binding types:

```bash
pnpm run cf-typegen
```

Apply the D1 schema migrations locally (using the D1 database UUID from `cloudflare.config.ts`):

```bash
pnpm exec cf d1 migrations apply d9333fd0-9027-4adf-9dc3-e63cbf92b8d1 --local
```

### 3. Environment Configuration

Non-secret environment bindings (`APP_ENV`, `LOG_LEVEL`, `BASE_URL`, `COOKIE_DOMAIN`) switch automatically between development and production via `mode` in `cloudflare.config.ts` (`cf dev` runs in `"development"` mode; `cf build` / `cf deploy` run in `"production"` mode).

Local `.dev.vars` secrets (`bindings.secret()` entries) are kept outside the repository and loaded via Vite's `envDir` (`tools/secrets.ts`) from `~/.esrar/derbent/.dev.vars` (for production, see [Production Secrets & Key Rotation](#5-production-secrets--key-rotation)):

```bash
SECRETS_DIR="$HOME/.esrar/derbent"
mkdir -p "$SECRETS_DIR"
chmod 700 "$HOME/.esrar" "$SECRETS_DIR"
touch "$SECRETS_DIR/.dev.vars"
chmod 600 "$SECRETS_DIR/.dev.vars"
```

Add your local secrets to `$SECRETS_DIR/.dev.vars`:

```env
RESEND_API_KEY=re_your_api_key_here
GITHUB_CLIENT_ID=your_github_client_id
GITHUB_CLIENT_SECRET=your_github_client_secret
GOOGLE_CLIENT_ID=your_google_client_id
GOOGLE_CLIENT_SECRET=your_google_client_secret
DERBENT_API_KEY=your_generated_admin_bearer_secret
DERBENT_ENCRYPTION_KEY=your_generated_encryption_secret
```

Generate separate 32-byte secrets for `DERBENT_API_KEY` (used exclusively for `/api/admin/*` Bearer authentication) and `DERBENT_ENCRYPTION_KEY` (used via Web Crypto HKDF-SHA256 for AES-256-GCM encryption of secret settings in D1, TOTP 2FA secrets in D1, and cached dynamic settings in KV):

```bash
openssl rand -hex 32
openssl rand -hex 32
```

Notes:

- **Key Rotation:** `DERBENT_ENCRYPTION_KEY` supports a comma-separated key ring (`newKey,previousKey`): new writes encrypt with the first key while reads try each key in order. Rotating `DERBENT_API_KEY` never invalidates encrypted TOTP or setting records.
- **OAuth Callback URLs:** Configure GitHub and Google OAuth apps with `/auth/github/callback` and `/auth/google/callback` (e.g., `http://localhost:7777/auth/github/callback` locally and `https://derbent.zerdalu.com/auth/github/callback` in production).
- **PBKDF2 Limit:** `PBKDF2_ITERATIONS` is pinned to `100000` (the Cloudflare Workers Web Crypto maximum).
- **Dynamic Apps & Settings:** Applications are stored in the D1 `apps` table, cached in KV (`derbent_apps_cache`), and managed via `/api/admin/apps` (including `show_on_dashboard` to hide internal apps from `/`). Global `ALLOW_SIGNUPS` and `ALLOW_LOGINS` toggles and other dynamic settings require `USE_DYNAMIC_CONFIG=true`; `APP_ENV` is deploy-time only and cannot be changed at runtime.

### 4. Development & Verification

Run locally on port `7777` (configured in `vite.config.ts`):

```bash
pnpm run dev
```

Typecheck, build, test, lint, and format check:

```bash
pnpm run build
pnpm run test
pnpm run lint
pnpm run fmt:check
```

Deploy:

```bash
pnpm run deploy
```

### 5. Production Secrets & Key Rotation

Production secrets are managed with the Cloudflare CLI (`cf workers secrets`). Secrets persist across `pnpm run deploy`, so they only need to be set once and whenever they are rotated.

| Secret                   | Purpose                                                                                    | Safe to rotate anytime?                                   |
| ------------------------ | ------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| `DERBENT_API_KEY`        | Bearer authentication for `/api/admin/*` (Service Binding calls from the dashboard Worker) | Yes — update the dashboard Worker's copy at the same time |
| `DERBENT_ENCRYPTION_KEY` | HKDF-SHA256 → AES-256-GCM encryption of TOTP secrets, secret settings, and KV config cache | Only with a key ring if encrypted data already exists     |

> [!WARNING]
> Replacing `DERBENT_ENCRYPTION_KEY` outright makes existing encrypted TOTP secrets and secret settings undecryptable (2FA users would be locked out). Always run step 1 first.

#### Step 1: Check for existing encrypted data

```bash
pnpm exec cf d1 query d9333fd0-9027-4adf-9dc3-e63cbf92b8d1 \
  --sql "SELECT COUNT(*) AS totp FROM users WHERE two_factor_secret IS NOT NULL; SELECT COUNT(*) AS secrets FROM settings WHERE is_secret = 1 AND value IS NOT NULL"
```

- **Both counts are `0`:** set `DERBENT_ENCRYPTION_KEY` to the new key alone.
- **Either count is non-zero:** set `DERBENT_ENCRYPTION_KEY` to a key ring `NEW_KEY,OLD_KEY`. New writes encrypt with the first key; reads try each key in order. Records written before the API/encryption key split were encrypted with the previous `DERBENT_API_KEY`, so use that value as `OLD_KEY` for them.

The encrypted KV config cache (`derbent_config_cache`) needs no action: if it cannot be decrypted with the new key, it is rebuilt from D1 automatically.

#### Step 2: Generate and upload new secrets

Write the secrets to a private temporary file so values never appear in shell history or the process list, then apply both in a single Worker version with `bulk-edit`:

```bash
NEW_API_KEY="$(openssl rand -hex 32)"
NEW_ENC_KEY="$(openssl rand -hex 32)"
# Key ring only if step 1 found encrypted data: NEW_ENC_KEY="$NEW_ENC_KEY,<old key>"

SECRETS_FILE="$(mktemp)"
chmod 600 "$SECRETS_FILE"
cat > "$SECRETS_FILE" <<EOF
{
  "DERBENT_API_KEY":        { "type": "secret_text", "text": "$NEW_API_KEY" },
  "DERBENT_ENCRYPTION_KEY": { "type": "secret_text", "text": "$NEW_ENC_KEY" }
}
EOF

pnpm exec cf workers secrets bulk-edit --worker derbent --secrets @"$SECRETS_FILE" --dry-run   # preview (values redacted)
pnpm exec cf workers secrets bulk-edit --worker derbent --secrets @"$SECRETS_FILE"
```

Keep `$NEW_API_KEY` available for step 3, then remove the file and verify:

```bash
shred -u "$SECRETS_FILE"
pnpm exec cf workers secrets list --worker derbent
```

To change a single secret, use `pnpm exec cf workers secrets update <NAME> --worker derbent --type secret_text --text "<value>"` (note that `--text` exposes the value on the command line).

#### Step 3: Update the Admin Dashboard Worker

Immediately set the dashboard Worker's `DERBENT_API_KEY` to the same `$NEW_API_KEY`, otherwise its `/api/admin/*` calls will return `401` (and be recorded as `admin_auth_failed` audit events):

```bash
pnpm exec cf workers secrets update DERBENT_API_KEY --worker <dashboard-worker-name> --type secret_text --text "$NEW_API_KEY"
unset NEW_API_KEY NEW_ENC_KEY
```

#### Step 4: Apply migrations and deploy

```bash
pnpm exec cf d1 migrations apply d9333fd0-9027-4adf-9dc3-e63cbf92b8d1   # remote (omit --local)
pnpm run deploy
```

#### Step 5: Update local development secrets

Generate separate local values (never reuse production secrets) in `~/.esrar/derbent/.dev.vars`.

#### Retiring an old encryption key

If you used a key ring, keep `OLD_KEY` until every record encrypted with it has been re-encrypted. Records are re-encrypted with the primary key only when they are rewritten (a user re-enrolls 2FA, or an admin re-saves secret settings via `PATCH /api/admin/settings`). Once step 1 shows no remaining data that depends on the old key, re-run step 2 with the single new key.

---

## Integration for Consuming Apps (Worker RPC)

Derbent exports `DerbentWorker` (extending `WorkerEntrypoint`) from `worker/index.ts`, exposing typed RPC methods that are unreachable from public HTTP traffic.

### 1. Service Binding Configuration

Bind to the `derbent` Worker in your consuming app's Cloudflare config (`wrangler.jsonc` or `cloudflare.config.ts`):

```jsonc
{
  "services": [
    {
      "binding": "DERBENT_SERVICE",
      "service": "derbent",
    },
  ],
}
```

### 2. Verification Helper

Pass the user's raw `Cookie` header, target `appId`, `cf-connecting-ip`, and `user-agent` to `DERBENT_SERVICE.verifySession(...)`. Consuming apps can optionally cache verified sessions in `caches.default` using a SHA-256 hash of both the `Cookie` and `User-Agent` headers (Cloudflare Cache API ignores `Vary: Cookie`, and binding the cache key to `User-Agent` preserves hijack detection):

```typescript
import type { Context } from "hono";
import type { RpcVerifyResult } from "@shared/schemas/auth";

export async function verifyWithDerbent(c: Context, appId: string) {
  const cookie = c.req.header("Cookie") || "";
  if (!cookie) {
    return c.json({ error: "Unauthorized" }, 401);
  }

  const clientIp = c.req.header("cf-connecting-ip") || "127.0.0.1";
  const clientUa = c.req.header("user-agent") || "";
  if (!clientUa) {
    return c.json({ error: "Missing User-Agent" }, 400);
  }

  const hashInput = `${cookie}\0${clientUa}`;
  const hashBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(hashInput));
  const authHash = Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const currentUrl = new URL(c.req.url);
  const cacheUrl = new URL(`${currentUrl.origin}/_internal_auth_cache`);
  cacheUrl.searchParams.set("app_id", appId);
  cacheUrl.searchParams.set("auth_hash", authHash);
  const cacheKey = new Request(cacheUrl.toString());

  const cache = caches.default;
  const cached = await cache.match(cacheKey);
  if (cached) {
    return cached;
  }

  const result: RpcVerifyResult = await c.env.DERBENT_SERVICE.verifySession(cookie, appId, clientIp, clientUa);

  if (!result.ok) {
    return c.json({ error: result.message, code: result.code }, result.status);
  }

  const response = new Response(JSON.stringify(result.session), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "private, max-age=60",
    },
  });

  await cache.put(cacheKey, response.clone());
  return response;
}
```

### 3. RPC Reference

#### `verifySession(cookieHeader, appId, clientIp, clientUserAgent)`

Verifies the `derbent_session` cookie and checks that global `ALLOW_LOGINS` and the target `appId`'s `allow_logins` are enabled. In steady state, `verifySession` resolves entirely from KV + isolate memory (`session:<id>`, `user_ver:<userId>`, and `derbent_apps_cache`) with zero D1 queries.

> **KV Eventual Consistency Note:** Because sessions and `user_ver:<userId>` records live in Cloudflare KV to keep edge verification off D1, session revocations (logout, password reset/change, 2FA change, lock, or deletion) propagate globally across remote Cloudflare PoPs within KV's eventual consistency window (typically up to ~60 seconds, plus any optional `caches.default` TTL in consuming Workers).

Returns a discriminated union `RpcVerifyResult`:

- Success:

```json
{
  "ok": true,
  "session": {
    "userId": "018f3a5b-7b2a-7c81-9d4f-123456789abc",
    "email": "user@example.com",
    "createdAt": 1709654321000,
    "ip": "203.0.113.42",
    "userAgent": "Mozilla/5.0...",
    "tokenVersion": 1,
    "data": {}
  }
}
```

- Failure: `{ "ok": false, "status": 400 | 401 | 403 | 500, "code": "...", "message": "..." }`

#### `logoutSession(cookieHeader)`

Destroys the active `derbent_session` in KV and logs the logout event. Returns `{ "ok": true }` or `{ "ok": false, "status": 400 | 401 | 403 | 500, "code": "...", "message": "..." }`.

#### `adminFetch(request)`

Dispatches an internal `Request` (targeting `/api/admin/*` with `Authorization: Bearer <DERBENT_API_KEY>`) to Derbent's internal Admin router over a Cloudflare Service Binding. Public internet requests to `/api/admin/*` return `404 NOT_FOUND` in production.

---

## Auth & Public API Reference

All JSON API endpoints return the `ApiResponse<T>` envelope:

- Success: `{ "success": true, "data": ... }`
- Error: `{ "success": false, "error": { "code": "...", "message": "..." } }`

`/api/auth/*` endpoints enforce IP rate limiting (`AUTH_LIMITER`), and state-changing requests enforce `application/json` plus `Origin` / `Sec-Fetch-Site` CSRF validation.

| Endpoint                                | Method | Description                                                                            |
| :-------------------------------------- | :----- | :------------------------------------------------------------------------------------- |
| `/api/health`                           | `GET`  | Service health status                                                                  |
| `/api/auth/dashboard`                   | `GET`  | Active account session and visible registered apps                                     |
| `/api/auth/context`                     | `GET`  | Target app context and OAuth provider flags                                            |
| `/api/auth/login`                       | `POST` | Password login (returns `authenticated`, `requires_2fa`, or `verification_required`)   |
| `/api/auth/register`                    | `POST` | Register account and enqueue verification email (uniform response against enumeration) |
| `/api/auth/verify-email`                | `POST` | Verify account using email token                                                       |
| `/api/auth/logout`                      | `POST` | Revoke active session                                                                  |
| `/api/auth/logout-all`                  | `POST` | Revoke all sessions across every device for the authenticated user                     |
| `/api/auth/forgot-password`             | `POST` | Request password reset email                                                           |
| `/api/auth/reset-password`              | `POST` | Complete password reset using token                                                    |
| `/api/auth/change-password`             | `POST` | Change password for authenticated session                                              |
| `/api/auth/magic-link/request`          | `POST` | Send one-time magic link email                                                         |
| `/api/auth/magic-link/preview`          | `POST` | Preview masked target account email for a magic link token without consuming it        |
| `/api/auth/magic-link/verify`           | `POST` | Sign in with one-time magic link token                                                 |
| `/api/auth/2fa/setup`                   | `GET`  | Check 2FA status or generate setup secret & `otpauthUrl`                               |
| `/api/auth/2fa/enable`                  | `POST` | Confirm TOTP code and enable 2FA                                                       |
| `/api/auth/2fa/disable`                 | `POST` | Confirm TOTP code and disable 2FA                                                      |
| `/api/auth/2fa/verify`                  | `POST` | Complete 2FA challenge during sign-in using `HttpOnly` challenge cookie                |
| `/auth/github`, `/auth/github/callback` | `GET`  | GitHub OAuth flow                                                                      |
| `/auth/google`, `/auth/google/callback` | `GET`  | Google OAuth flow                                                                      |

---

## Admin API Reference (Service Binding Only in Production)

In production, `/api/admin/*` is hidden from the public internet (`404 NOT_FOUND`) and is reachable exclusively via Cloudflare Service Bindings (`c.env.DERBENT_SERVICE.adminFetch(req)` or `c.env.DERBENT_SERVICE.fetch(new Request("https://auth.internal/api/admin/..."))`; in `development`, `http://localhost:7777/api/admin/*` is also enabled). All `/api/admin/*` endpoints require `Authorization: Bearer <DERBENT_API_KEY>`, log failed auth attempts and mutations to `audit_logs`, and return `ApiResponse<T>`.

| Endpoint                          | Method   | Description                                                                                                              |
| :-------------------------------- | :------- | :----------------------------------------------------------------------------------------------------------------------- |
| `/api/admin/stats`                | `GET`    | Dashboard metrics and 30-day signup/login trends                                                                         |
| `/api/admin/settings`             | `GET`    | Read effective runtime settings with secret masking                                                                      |
| `/api/admin/settings`             | `PATCH`  | Update or clear dynamic settings in D1 + encrypted KV cache (requires `USE_DYNAMIC_CONFIG=true`; `APP_ENV` is read-only) |
| `/api/admin/apps`                 | `GET`    | List registered apps                                                                                                     |
| `/api/admin/apps/:id`             | `GET`    | Get app configuration                                                                                                    |
| `/api/admin/apps`                 | `POST`   | Register a new app                                                                                                       |
| `/api/admin/apps/:id`             | `PATCH`  | Update app configuration                                                                                                 |
| `/api/admin/apps/:id`             | `DELETE` | Delete an app                                                                                                            |
| `/api/admin/users`                | `GET`    | Paginated user list (`?page=1&limit=20&search=email`)                                                                    |
| `/api/admin/users/:id`            | `GET`    | Get user profile (`AdminUserView`, omitting password hashes and 2FA secrets)                                             |
| `/api/admin/users/:id`            | `PATCH`  | Update user metadata or email verification status                                                                        |
| `/api/admin/users/:id/password`   | `POST`   | Force reset a password-based user's password                                                                             |
| `/api/admin/users/:id/2fa`        | `DELETE` | Disable 2FA for a user, clear pending setup tokens, and rotate `token_version`                                           |
| `/api/admin/users/:id/sessions`   | `DELETE` | Revoke all active sessions for a user                                                                                    |
| `/api/admin/users/:id/lock`       | `POST`   | Lock or unlock a user account                                                                                            |
| `/api/admin/users/:id`            | `DELETE` | Delete user, purge associated tokens/counters, and anonymize historical audit logs                                       |
| `/api/admin/audit-logs`           | `GET`    | Paginated audit logs (`?page=1&limit=50&action=...`)                                                                     |
| `/api/admin/users/:id/audit-logs` | `GET`    | Paginated audit logs for a specific user                                                                                 |

---

## Security & Architecture

- **No JWTs:** Opaque session tokens stored in Cloudflare KV under the `session:` namespace with strict session ID format validation and bounded cookie parsing.
- **Scoped `HttpOnly` Cookies:** The `derbent_session` cookie uses `COOKIE_DOMAIN` for cross-subdomain SSO, while OAuth state cookies, registration verification nonce cookies, and pre-2FA challenge cookies use the `__Host-` prefix in production (never exposed to JavaScript or sibling subdomains).
- **Single Account & Anti-Enumeration:** Each email maps to a single global account across all connected apps; `/api/auth/register` keeps pending registrations out of `users` until verification, binds verification tokens to a same-browser `__Host-` nonce cookie (prompting for password setup on cross-device verification), and OAuth accounts bind to immutable provider subject IDs (`oauth_identities`) without silent email-only auto-linking into existing password accounts.
- **Hashed, Version-Bound Tokens & Atomic Cooldowns:** Email verification, password reset, magic-link, and 2FA challenge tokens are stored as SHA-256 digests in D1, bound to `token_version`, and paired with atomic single-statement `ON CONFLICT` D1 email cooldowns.
- **Separated Keys & HKDF At-Rest Encryption:** Admin API authentication (`DERBENT_API_KEY`) is isolated from data-at-rest encryption (`DERBENT_ENCRYPTION_KEY`), which derives domain-separated AES-256-GCM keys via Web Crypto HKDF-SHA256 and fails closed if missing.
- **Hijack & Eventually Consistent Revocation Protection:** Sessions verify `User-Agent` consistency, cached application login availability, and KV-backed `token_version` revocation state (`user_ver:<userId>`), trading KV's ~60s eventual consistency window to keep `verifySession` completely off D1 in steady state.
- **Static Asset Hardening:** `public/_headers` enforces strict `Content-Security-Policy` (no `'unsafe-inline'` in `script-src`), `Strict-Transport-Security`, and `X-Frame-Options: DENY`.
- **Scheduled Maintenance:** Daily cron (`0 0 * * *`) prunes `audit_logs` older than `AUDIT_LOG_RETENTION_DAYS` along with expired rows from `auth_tokens` and `auth_counters` in bounded batches.

---

## Library Stack

- React - https://react.dev/
- Base UI - https://base-ui.com/
- Tailwind CSS - https://tailwindcss.com/
- cn - https://github.com/shadcn-ui/cn
- Phosphor Icons - https://phosphoricons.com/
- Zustand - https://zustand.docs.pmnd.rs/
- Valibot - https://valibot.dev/
- Hono - https://hono.dev/
- Cloudflare CLI (`cf`) - https://developers.cloudflare.com/cf/get-started/
- Vite - https://vite.dev/
- Oxlint - https://oxc.rs/docs/guide/usage/linter.html
- Oxfmt - https://oxc.rs/docs/guide/usage/formatter.html
- Vitest - https://vitest.dev/
- Babel + React Compiler - https://babel.dev/
- TypeScript - https://www.typescriptlang.org/
