# Derbent Codebase Audit

- **Date:** 2026-12-27
- **Commit:** `b4b4dc5` (`gövde`)
- **Scope:** Full repository (`worker/`, `shared/`, `src/`, `ui/`, `tools/`, `migrations/`, `public/`, `docs/`, config & tests)
- **Status Legend:**
  - `[ ] Open` — Not yet decided or fixed
  - `[~] In Progress` — Decision made, currently being implemented
  - `[x] Fixed` — Implemented and verified (record commit / notes under the issue)
  - `[-] Won't Fix` — Explicitly accepted as-is (record rationale under the issue)

## Workflow for Addressing Issues

Issues are ordered from **most severe (`P0`) to least severe (`P3`)**. When addressing an issue:

1. Discuss and confirm the chosen option in the issue's **Decision / Fix Options** section before editing code.
2. Implement the fix, update/add tests and affected docs, and satisfy the issue's **Verification Criteria** plus the repo verification suite (`pnpm build`, `pnpm test`, `pnpm lint`, `pnpm fmt:check`).
3. Update both the **Status Tracker** table below and the issue's own **Status** line (recording the decision and commit hash or summary).

---

## Status Tracker

| ID     | Severity      | Status | Area               | Summary                                                                                                |
| :----- | :------------ | :----- | :----------------- | :----------------------------------------------------------------------------------------------------- |
| AUD-01 | P0 — Critical | `[x]`  | Worker / RateLimit | Single `10 req/min` `AUTH_LIMITER` bucket shared by all auth routes including read-only `GET`s         |
| AUD-02 | P0 — Critical | `[x]`  | Worker / Admin     | Global pre-auth lockout (20 failures) DoS'es `/api/admin/*` for valid keys + IP header spoofing        |
| AUD-03 | P0 — Critical | `[x]`  | Worker / Config    | Any secret decryption error freezes stale `derbent_config_cache` in KV for 30 days                     |
| AUD-04 | P0 — Critical | `[x]`  | Worker / Security  | `/auth/*` and `/api/*` redirect blocker bypassed via absolute `BASE_URL` redirects                     |
| AUD-05 | P0 — Critical | `[x]`  | Worker / Auth      | Unauthenticated per-email lockout DoS (`>= 15` attempts) + 3 D1 round-trips on every valid login       |
| AUD-06 | P1 — High     | `[ ]`  | Worker / Sessions  | Exact `User-Agent` pinning breaks on browser auto-updates, rejects empty UA, adds false alerts         |
| AUD-07 | P1 — High     | `[ ]`  | Worker / Sync      | Stale `is_locked` / `token_version` races overwrite KV `-1` tombstones + non-atomic 2FA disable        |
| AUD-08 | P1 — High     | `[ ]`  | Worker / Auth      | Lockouts revoke sessions and say "Please sign in again" while keeping counters that block users        |
| AUD-09 | P1 — High     | `[ ]`  | Frontend / 2FA     | OAuth 2FA setup fails with `401 REAUTH_REQUIRED` after QR scan and silently redirects to `/login`      |
| AUD-10 | P1 — High     | `[ ]`  | Tools / Config     | `deriveDomainDefaults` slices last 2 labels, producing invalid Public Suffix cookie domains            |
| AUD-11 | P1 — High     | `[ ]`  | Tools / Email      | `--bootstrap-secrets` + production `EMAIL_QUEUE` silently drops all emails without failing             |
| AUD-12 | P1 — High     | `[ ]`  | Auth / 2FA         | No 2FA recovery / backup codes (lost device causes permanent lockout until admin intervention)         |
| AUD-13 | P2 — Medium   | `[ ]`  | Frontend / Auth    | `LoginPage`/`RegisterPage` swallow `/api/auth/context` errors and reflect raw `app_id` in UI           |
| AUD-14 | P2 — Medium   | `[ ]`  | Worker / Cookies   | Login and 2FA rotation never expire stale host-only `derbent_session` cookies                          |
| AUD-15 | P2 — Medium   | `[ ]`  | Worker / Repo      | `verifyEmail`/`updatePassword` (`requireUnlocked=true`) report deleted users as `403 locked`           |
| AUD-16 | P2 — Medium   | `[ ]`  | Worker / Routing   | Brittle `cf-ray` header heuristic breaks Service Binding `fetch()` and duplicates `adminFetch`         |
| AUD-17 | P2 — Medium   | `[ ]`  | Frontend / UX      | False logout toast on refresh failure, persistent `?success=`/`?error=` params, static `APP_NAME`      |
| AUD-18 | P2 — Medium   | `[ ]`  | Tools / CLI        | `pnpm cfg` reconfigure wipes `tagline`/`cron`/`rateLimit`/`defaults` and ignores script failures       |
| AUD-19 | P2 — Medium   | `[ ]`  | Tools / Build      | `cloudflare.profile` ignored by `dev`/`build`; `cloudflare.config.ts` untyped; `package.json` coupling |
| AUD-20 | P2 — Medium   | `[ ]`  | Worker / OAuth     | Dead `linkUserId` code (~75 LOC), ~200 LOC duplicate OAuth handlers, public `state` leak               |
| AUD-21 | P2 — Medium   | `[ ]`  | Worker / Config    | `PBKDF2_ITERATIONS` wired across 11 files even though min and max are both hardcoded to `100000`       |
| AUD-22 | P2 — Medium   | `[ ]`  | Worker / Perf      | Per-request 18-object DI & config overhead, double KV/JSON work, full-SVG loads, extra D1 reads        |
| AUD-23 | P2 — Medium   | `[ ]`  | Worker / Audit     | Spurious and out-of-order `"logout"` audit logs after login, password change, and `logout-all`         |
| AUD-24 | P3 — Low      | `[ ]`  | Database / D1      | Redundant `idx_audit_logs_created_at` index and missing `(user_id, created_at)` index                  |
| AUD-25 | P3 — Low      | `[ ]`  | Worker / Headers   | Security header drift (`Referrer-Policy`, `HSTS`) between `public/_headers` and `worker/index.ts`      |
| AUD-26 | P3 — Low      | `[ ]`  | Testing            | Monolithic 2,475-line test file backed by a 390-line fake string-matching D1 mock; no UI tests         |
| AUD-27 | P3 — Low      | `[ ]`  | Shared / Frontend  | Hand-rolled 680-line QR encoder (wrong `quietZone = 2`) and 307-line regex SVG sanitizer               |
| AUD-28 | P3 — Low      | `[ ]`  | Codebase Hygiene   | Dead `verification_required` variant, ~15 unused repo/util methods, 7 unused `ui/` components          |
| AUD-29 | P3 — Low      | `[ ]`  | Repo Hygiene       | Committed `skills/system/run-workflow/SKILL.md`, failing `pnpm fmt:check`, stale `ai/` prompts         |

---

## P0 — Critical

### AUD-01: Single `10 req/min` `AUTH_LIMITER` bucket shared by every auth route (including read-only `GET` endpoints)

- **Status:** `[x] Fixed` — Adopted single-binding bucketed approach: removed `AUTH_LIMITER` from read-only (`dashboard`, `context`, `2fa/setup`) and logout (`logout`, `logout-all`) routes; partitioned `AUTH_LIMITER` keys by functional bucket (`credentials`, `2fa`, `email`, `token`, `oauth`); raised `DEFAULT_RATE_LIMIT` to `{ limit: 20, period: 60 }`; added `Retry-After` (from `AUTH_RATE_LIMIT_PERIOD`) on JSON `429` responses; redirected rate-limited `GET /auth/*` navigations to `/login?error=too_many_requests` (handled in `LoginPage`).
- **Severity:** P0 — Critical
- **Locations:**
  - `tools/config.ts:15` (`DEFAULT_RATE_LIMIT = { limit: 10, period: 60 }`)
  - `cloudflare.config.ts:68-73` (`AUTH_LIMITER` binding)
  - `worker/middleware/guard.middleware.ts:13-31` (`rateLimit()`)
  - `worker/index.ts:139-163` (every route in `authApiRoutes` plus `/auth/github*` and `/auth/google*`)

#### Current Behavior & Root Cause

A single Cloudflare Workers Rate Limit binding (`AUTH_LIMITER`, default `10` requests per `60` seconds per IPv4 address or IPv6 `/64` prefix) is attached uniformly to all 19 auth routes—including non-mutating SPA bootstrap endpoints (`GET /api/auth/dashboard`, `GET /api/auth/context`, `GET /api/auth/2fa/setup`), `POST /api/auth/logout`, `POST /api/auth/magic-link/preview`, and OAuth redirects/callbacks (`/auth/github`, `/auth/github/callback`, `/auth/google`, `/auth/google/callback`).

#### Impact / Failure Scenario

1. A single legitimate user signing in with 2FA and opening settings triggers:
   1. `GET /api/auth/dashboard`
   2. `GET /api/auth/context` (on `/login`)
   3. `POST /api/auth/login` (returns `requires_2fa`)
   4. `POST /api/auth/2fa/verify`
   5. `GET /api/auth/dashboard` (after redirect to `/`)
   6. `GET /api/auth/2fa/setup`
   7. One typo, refresh, or logout hits `9–10` requests in `< 30` seconds and returns `429 Too Many Requests`.
2. Any shared NAT (office Wi-Fi, home router, university network, carrier CGNAT, or IPv6 `/64` subnet) with 2+ concurrent users immediately triggers `429`s just loading `/login` or `/`.
3. Compounded by **AUD-13**: when `GET /api/auth/context` receives `429`, `LoginPage` silently ignores the failure and hides OAuth buttons and the Sign-Up link with no error banner.

#### Decision / Fix Options

- **Option A (Recommended): Split rate limiters by endpoint sensitivity.**
  - Remove `AUTH_LIMITER` from `GET /api/auth/dashboard`, `GET /api/auth/context`, `GET /api/auth/2fa/setup`, and `POST /api/auth/logout` (or place them behind a generous read/session limiter, e.g. `60–120 req/min` with a separate namespace/key prefix like `read:<ip>`).
  - Keep strict rate limiting (`10–20 req/min`, keyed by route group + IP such as `login:<ip>`, `email:<ip>`, `oauth:<ip>`) on credential-stuffing, token-guessing, and email-sending endpoints (`login`, `register`, `forgot-password`, `reset-password`, `change-password`, `verify-email`, `magic-link/*`, `2fa/*`, `/auth/*`).
  - Note: Cloudflare Rate Limiting namespaces share one `limit`/`period` per binding, so either define a second binding (e.g. `AUTH_READ_LIMITER`) or scope `AUTH_LIMITER` strictly to sensitive mutating/auth endpoints with route-group key prefixes (`${bucket}:${rateLimitKey}`).
- **Option B: Keep one binding, raise default limit (e.g. `30/60s`) and exclude read-only `GET` routes + `logout`.** Simpler config (no second namespace ID required per clone in `derbent.config.json`).

#### Verification Criteria

- Normal login → 2FA → dashboard → 2FA setup → logout cycle does not exhaust rate limits for multiple users behind one IP.
- Credential/token/email endpoints still enforce per-IP rate limiting and return `429 TOO_MANY_REQUESTS`.
- Update `worker/index.test.ts` rate-limiter tests and `docs/API.md` / `tools/config.ts` defaults if changed.

---

### AUD-02: Global pre-auth lockout in `adminAuth` causes full Admin API DoS + `x-admin-client-ip` header spoofing

- **Status:** `[x] Fixed` — Adopted Option A: `adminAuth()` now verifies `Authorization: Bearer <DERBENT_ADMIN_API_KEY>` (renamed from `DERBENT_API_KEY`) in constant time first (0 D1 reads for valid callers, immune to mid-rotation / bad-caller DoS), ignores untrusted `x-admin-client-ip` / `x-admin-user-agent` on failed attempts (using `cf-connecting-ip` / `user-agent` or `"service-binding"`), caps `admin_auth_failed` audit logs, returns `429` with `Retry-After: 300` only to repeated invalid attempts, and removed unused `TokenRepository.getAdminAuthFailureCounts`.
- **Severity:** P0 — Critical
- **Locations:**
  - `worker/middleware/guard.middleware.ts:9-11`, `33-116` (`adminAuth`)
  - `worker/utils/runtime.ts:155-160` (`getAdminActorInfo`)
  - `worker/repositories/token.repository.ts:563-598` (`getAdminAuthFailureCounts`, `incrementAdminAuthFailures`)
  - `worker/index.test.ts:1572-1627` (existing test asserting the global lockout behavior)

#### Current Behavior & Root Cause

1. In `adminAuth()`, lines `55-68` read `admin_auth_fail:ip:<ip>` and `admin_auth_fail:global` from D1 **before** checking the `Authorization: Bearer <DERBENT_API_KEY>` header.
2. If `ipFailures >= 5` **or** `globalFailures >= 20` within a 300-second window, `adminAuth` immediately returns `429` without ever evaluating the Bearer token.
3. `getAdminActorInfo(c)` resolves `actor.ip` as `c.req.header("x-admin-client-ip") || c.req.header("cf-connecting-ip") || "service-binding"`. It blindly trusts `x-admin-client-ip` over Cloudflare's authenticated `cf-connecting-ip`.

#### Impact / Failure Scenario

1. **Self-DoS during key rotation:** As documented in `docs/SECRETS.md:135`, when rotating `DERBENT_API_KEY`, Derbent is updated in Step 2 before the Admin Dashboard Worker is updated in Step 3. If the dashboard Worker sends 20 requests during that window with the old key, `admin_auth_fail:global` hits `20` and **blocks even the newly updated dashboard Worker with the valid `DERBENT_API_KEY` for 5 minutes**.
2. **Global DoS by any single misbehaving caller:** One broken cron/staging script or compromised caller sending 20 invalid requests takes down `/api/admin/*` globally for every legitimate admin operator.
3. **Audit/bucket spoofing:** Any caller able to hit `adminApp` (in dev, or via an internal binding) can pass arbitrary `x-admin-client-ip` / `x-admin-user-agent` values, poisoning `admin_auth_failed` audit logs or locking out a specific operator IP (`5` attempts) by setting `x-admin-client-ip: <victim-ip>`.
4. Note also: `DERBENT_API_KEY` is a 256-bit (64 hex char) server-to-server secret, only reachable over a Cloudflare Service Binding in production—a 20-request global pre-auth kill switch does not meaningfully defend against guessing a 256-bit key, while creating a high-impact availability footgun.

#### Decision / Fix Options

- **Option A (Recommended):**
  - Remove the pre-auth `globalFailures` block against valid keys (or only apply rate limiting to **failed** responses / use Cloudflare's `AUTH_LIMITER` or a higher per-source limiter that never blocks a valid 256-bit Bearer token—wait: checking constant-time Bearer equality first means valid callers can never be DoS'ed, while invalid attempts still get rate-limited / logged; or keep a generous per-IP/binding failure throttle only on invalid attempts and alert on bursts).
  - Never let unauthenticated requests spoof audit IP: if `cf-connecting-ip` is present (public/dev HTTP), prefer `cf-connecting-ip` over `x-admin-client-ip`, and only trust `x-admin-client-ip` / `x-admin-user-agent` **after** `isAuthorized === true` (for authenticated Service Binding calls).
- **Option B:** Keep per-IP pre-auth lockout only (remove `globalFailures` completely) and still untrust `x-admin-client-ip` before authentication.

#### Verification Criteria

- Sending 20+ invalid Bearer tokens from one caller does **not** block a legitimate caller with the valid `DERBENT_API_KEY`.
- Unauthenticated `admin_auth_failed` logs cannot spoof arbitrary IPs via `x-admin-client-ip` when `cf-connecting-ip` is present (or log `"unauthenticated"` / actual source).
- Update the test in `worker/index.test.ts:1572-1627` to match the chosen behavior.

---

### AUD-03: Any single secret decryption error freezes stale `derbent_config_cache` in KV for up to 30 days

- **Status:** `[x] Fixed` — Adopted Option A: added `SettingsRepository.loadDecryptedConfig(masterKey)` returning `{ config, failedSecretKeys }`; updated `buildAndCacheConfig` to call `invalidateCache()` whenever any secret fails decryption or `kv.put()` fails (preventing stale 30-day KV values from shadowing updates); updated `AdminSettingsService.getSettings()` to receive `DERBENT_ENCRYPTION_KEY`, mark `source: "database"` only for decrypted DB settings, and surface optional `decryption_error: true` on `SettingEntry`.
- **Severity:** P0 — Critical
- **Locations:**
  - `worker/repositories/settings.repository.ts:88-132` (`buildAndCacheConfig`, unused `invalidateCache`)
  - `worker/services/admin-settings.service.ts:119-145` (`getSettings`), `172-177` (`updateSettings`)
  - `worker/middleware/config.middleware.ts:85-100` (`resolveEffectiveConfig`)

#### Current Behavior & Root Cause

1. In `SettingsRepository.buildAndCacheConfig(masterKey)` (`settings.repository.ts:112-116`):
   ```ts
   if (hadDecryptionError) {
     console.warn("[SettingsRepo] Skipping KV config cache write due to secret decryption error.");
     return configMap;
   }
   ```
   When **any** secret row in the `settings` table fails to decrypt (e.g., after an accidental key rotation or one corrupted row), `buildAndCacheConfig` skips `kv.put(this.cacheKey, ...)` **without deleting the existing `derbent_config_cache` entry from KV** (which was written with `expirationTtl: 2592000` = **30 days** at line `120`).
2. `SettingsRepository.invalidateCache()` (`settings.repository.ts:130-132`) is completely dead code—`AdminSettingsService.updateSettings()` (`admin-settings.service.ts:173-175`) never calls it.
3. In `AdminSettingsService.getSettings()` (`admin-settings.service.ts:119-143`), `source: "database"` is inferred solely by checking whether the raw encrypted D1 string is non-empty (`record.value.trim() !== ""`), even if decryption failed and `effectiveConfig` silently fell back to the static `env` binding.

#### Impact / Failure Scenario

1. Suppose `GOOGLE_CLIENT_SECRET` in D1 cannot be decrypted (corrupted or encrypted under a retired key).
2. An incident occurs and an admin uses `PATCH /api/admin/settings` to set `ALLOW_LOGINS: "false"` (emergency kill switch).
3. `applyMutationsBatch` saves `ALLOW_LOGINS = "false"` in D1.
4. `buildAndCacheConfig` fails on `GOOGLE_CLIENT_SECRET`, logs a warning, and **leaves the old `derbent_config_cache` (with `ALLOW_LOGINS = "true"`) untouched in KV**.
5. On the very next request, `resolveEffectiveConfig()` calls `settingsRepo.getCachedConfig(masterKey)` which **succeeds** and returns the old stale KV cache (`ALLOW_LOGINS = "true"`). The emergency kill switch is silently ignored for up to 30 days.
6. Meanwhile, `GET /api/admin/settings` reports `GOOGLE_CLIENT_SECRET` as `source: "database", value: "********"` if `env.GOOGLE_CLIENT_SECRET` happens to be set, hiding the decryption failure from operators.

#### Decision / Fix Options

- **Option A (Recommended):**
  - When `hadDecryptionError` is true in `buildAndCacheConfig`, **explicitly call `await this.invalidateCache()`** (deleting the stale KV cache so fresh D1 values take effect) AND consider surfacing a structured error or flag (or failing `PATCH /api/admin/settings` / warning in `GET /api/admin/settings` with `decryptionError` status rather than silently falling back and misreporting `source: "database"`).
  - Also avoid caching a broken partial config in `isolateConfigCache` for 5 seconds or make sure `getSettings()` checks actual decrypted keys rather than raw DB presence.
- **Option B:** In `AdminSettingsService.updateSettings()`, always call `await this.settingsRepo.invalidateCache()` before `buildAndCacheConfig(masterKey)`, and return a clear error/warning if any D1 secret fails decryption.

#### Verification Criteria

- Unit test: seed `derbent_config_cache` in KV with `ALLOW_LOGINS = "true"`, store one undecryptable secret row in D1 `settings`, call `updateSettings({ ALLOW_LOGINS: "false" })`, and assert the next `resolveEffectiveConfig()` returns `ALLOW_LOGINS === "false"` (and KV does not serve the stale cached value).
- Unit test: `getSettings()` does not report `source: "database"` for a secret row whose decryption failed and fell back to `env`.

---

### AUD-04: Trivial bypass of `/auth/*` and `/api/*` redirect protection via absolute `BASE_URL` URLs

- **Status:** `[x] Fixed` — Adopted Option B: `sanitizeRedirect()` now accepts `ownBaseUrl` (passed as `config.BASE_URL` from `resolveTargetApp` and `OAuthHandler`), checks both raw and `decodeURIComponent`-decoded normalized paths (blocking `/auth*`, `/api*`, encoded slashes/backslashes/control chars, and malformed `%` sequences) for both relative paths and same-origin `BASE_URL` URLs, and normalizes allowed same-origin `BASE_URL` URLs to relative `pathname + search + hash` while preserving external app URLs.
- **Severity:** P0 — Critical
- **Locations:**
  - `worker/utils/url.ts:13-73` (`isDisallowedRelativeRedirectPath`, `sanitizeRedirect`)
  - `worker/utils/runtime.ts:220-239`, `286-287` (`resolveAllowedOriginsForApp`, `resolveTargetApp`)
  - `worker/index.test.ts:1165-1182`, `2135-2139`

#### Current Behavior & Root Cause

1. `sanitizeRedirect(rawRedirect, allowedOrigins)` (`worker/utils/url.ts:39-44`) blocks redirecting to `/auth`, `/auth/*`, `/api`, and `/api/*` via `isDisallowedRelativeRedirectPath(trimmed)` **only inside the relative-path branch** (`trimmed.startsWith("/")`).
2. In the absolute-URL branch (`worker/utils/url.ts:48-70`), it checks scheme, rejects embedded credentials, and checks `parsedUrl.origin === new URL(allowed).origin`—**without checking `parsedUrl.pathname` against `/auth` or `/api`**.
3. Whenever `appId` is omitted, `resolveAllowedOriginsForApp` (`worker/utils/runtime.ts:229-231`) adds `config.BASE_URL` (e.g. `https://derbent.example.com`) to `allowedOrigins`.

#### Impact / Failure Scenario

- `sanitizeRedirect("/auth/github", ["https://derbent.example.com"])` → returns `"/"` (blocked).
- `sanitizeRedirect("https://derbent.example.com/auth/github", ["https://derbent.example.com"])` → returns **`"https://derbent.example.com/auth/github"`** (bypassed!).
- Same for `https://derbent.example.com/auth/google`, `https://derbent.example.com/api/auth/dashboard`, `https://derbent.example.com/api/health`, etc.
- This completely defeats the redirect-chaining defense added specifically in `worker/index.test.ts:2135-2139` (e.g., crafting a login/magic-link URL that chains immediately into `/auth/github` or an API endpoint).

#### Decision / Fix Options

- **Option A (Recommended):** Pass `baseUrl` (or own origin) into `sanitizeRedirect` (or check `isDisallowedPath(parsedUrl.pathname)` whenever `parsedUrl.origin === ownOrigin`), so both relative `/auth/*`, `/api/*` and absolute `${BASE_URL}/auth/*`, `${BASE_URL}/api/*` are uniformly blocked. Also check if consuming apps registered in `apps` should still be allowed to have paths like `/api/...` or `/auth/...` on **their own** origins (yes—only Derbent's own origin should block `/auth/*` and `/api/*`).
- **Option B:** Normalize absolute URLs whose origin matches `config.BASE_URL` down to relative `pathname + search + hash` first, then run them through the exact same relative-path validation (including `isDisallowedRelativeRedirectPath`). This also avoids unnecessary full-page reloads in the SPA when redirecting back to Derbent itself (e.g. `/2fa/setup`).

#### Verification Criteria

- `sanitizeRedirect("https://derbent.example.com/auth/github", ["https://derbent.example.com"], "https://derbent.example.com")` returns `"/"`.
- `sanitizeRedirect("https://derbent.example.com/api/auth/dashboard", ["https://derbent.example.com"], "https://derbent.example.com")` returns `"/"`.
- `sanitizeRedirect("https://derbent.example.com/2fa/setup", ["https://derbent.example.com"], "https://derbent.example.com")` remains allowed.
- `sanitizeRedirect("https://acme.example.com/auth/callback", ["https://acme.example.com"], "https://derbent.example.com")` remains allowed for external apps.

---

### AUD-05: Unauthenticated per-email hard lockout DoS + 3 D1 round-trips on every valid login

- **Status:** `[x] Fixed` — Adopted Option 1B + 2A: kept cross-IP per-email rate limiting and raised `MAX_EMAIL_LOGIN_ATTEMPTS` from `15` to `30`; moved `incrementAttempts()` to execute only on failed credentials so clean valid logins perform 0 D1 writes to `auth_counters`; switched login success cleanup to `clearIpAttempts()` (only when `ipAttempts > 0`) so legitimate logins never reset an attacker's distributed email counter (while `resetPassword` still clears both via `clearAttempts`); removed unused `getAttempts`/`getEmailAttempts`/`readActiveCount` from `LoginAttemptRepository`.
- **Severity:** P0 — Critical
- **Locations:**
  - `worker/services/auth.service.ts:29-30`, `151-225` (`MAX_IP_LOGIN_ATTEMPTS = 5`, `MAX_EMAIL_LOGIN_ATTEMPTS = 15`, `login()`)
  - `worker/repositories/login-attempt.repository.ts:56-105` (`getAttemptCounts`, `incrementAttempts`, `clearAttempts`)
  - `worker/index.test.ts:1441-1522` (existing test asserting the 15-attempt cross-IP lockout)

#### Current Behavior & Root Cause

1. On **every** `POST /api/auth/login` call:
   - Query 1: `SELECT key, count FROM auth_counters WHERE key IN (?, ?) AND expires_at > ?` (`getAttemptCounts`)
   - Query 2 (batch of 2 writes): `INSERT INTO auth_counters ... ON CONFLICT DO UPDATE` for both `login_attempt:<email>:<ip>` and `login_attempt_email:<email>` (`incrementAttempts`)
   - Query 3: `SELECT * FROM users WHERE email = ?`
   - PBKDF2 verification (100k iterations)
   - Query 4 (on valid login): `DELETE FROM auth_counters WHERE key IN (?, ?)` (`clearAttempts`)
2. When `emailAttempts >= 15` (across any IPs within 15 minutes), **all** password logins for that email—including from the legitimate user's own known/clean IP with the correct password—are rejected with `429`.
3. Conversely, when `emailAttempts` is `14` and the user logs in once, `clearAttempts()` deletes the global `login_attempt_email:<email>` counter, resetting the attacker's global budget too.

#### Impact / Failure Scenario

1. **Targeted account DoS:** An unauthenticated attacker sends 15 wrong passwords for `victim@example.com` (using 3 IPs × 5 tries, or 3 IPv6 `/64`s) every 15 minutes. The victim is completely unable to sign in with their password from anywhere, indefinitely.
2. **Unnecessary D1 write load:** Every legitimate password login performs 3 D1 writes (`2x UPSERT` + `1x DELETE`) to `auth_counters` purely as temporary reservations, creating D1 write contention and latency on the hottest write path.
3. Even if you keep pre-PBKDF2 reservation, doing `getAttemptCounts()` immediately before `incrementAttempts()` is redundant for non-locked requests: `incrementAttempts()` already returns the post-increment counts atomically.

#### Decision / Fix Options

- **Option A (Recommended — balanced security without trivial DoS):**
  - Keep strict per-`(email, ip)` lockout (`5` failures / 15 min) + IP rate limiting (`AUTH_LIMITER`).
  - Raise or replace the hard global per-email lockout: either raise `MAX_EMAIL_LOGIN_ATTEMPTS` substantially (e.g. `50–100` with exponential backoff or Cloudflare Turnstile/challenge rather than hard `429`), **or** allow a valid login from an IP with `ipAttempts === 0` (or only enforce hard lockout per `(email, ip)` + alert/audit on distributed attempts) so attackers cannot trivially lock out a user from their own IP with 15 requests.
  - Eliminate the redundant `getAttemptCounts()` read before `incrementAttempts()`, **or** only write to `auth_counters` on failed logins (accepting at most `AUTH_LIMITER` concurrent attempts during PBKDF2).
- **Option B (Keep hard distributed-guessing defense, fix waste):**
  - Keep per-email lockout if distributed password-spraying is higher risk than targeted account DoS in your threat model, but remove the redundant `getAttemptCounts()` pre-read (use a conditional SQL `UPDATE` / check `incrementAttempts` directly, or only clear `ipKey` on success via `clearIpAttempts` rather than resetting the global `emailKey`).

#### Verification Criteria

- Documented and tested trade-off between distributed brute-force protection and targeted lockout DoS.
- Valid logins no longer perform redundant `getAttemptCounts` + `incrementAttempts` + `clearAttempts` churn.
- Update `worker/index.test.ts:1441-1522` to reflect the chosen policy.

---

## P1 — High

### AUD-06: Exact `User-Agent` pinning causes false lockouts & hijack alerts, rejects empty `User-Agent`, and adds minimal real security

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `worker/services/auth-session.service.ts:48-51`, `86-89`, `169-186` (`createSessionForUser`, `handleSuccessfulAuthentication`, `verifySession`)
  - `worker/services/auth-two-factor.service.ts:102-105`, `120-130` (`verifyTwoFactorLogin`)
  - `worker/handlers/http.utils.ts:36-41` (`getActiveSession`)
  - `worker/index.ts:346-353` (`verifySession` RPC)
  - `docs/INTEGRATION.md:99`, `292-295`, `590-593`

#### Current Behavior & Root Cause

1. Session creation records the full raw `User-Agent` string in KV (`session.userAgent`) and throws `400 Missing User-Agent header` if it is blank.
2. Every `verifySession()` call compares `session.userAgent !== normalizedUa` for exact string equality; any difference returns `401 Session invalid (Client Mismatch)` and logs a `security_alert_hijack` event to D1.
3. The same exact comparison runs on `verifyTwoFactorLogin()`.

#### Impact / Failure Scenario

1. **False-positive logouts & alert fatigue:** Chrome, Edge, Firefox, and Safari auto-update silently every week or two, bumping the browser version inside `User-Agent` (e.g. `Chrome/132.0.0.0` → `Chrome/133.0.0.0`). Every active user gets kicked out mid-session and triggers `security_alert_hijack` alerts. Toggling "Request Desktop Website" on iOS/Android or transitioning between Safari and an in-app WebView does the same.
2. **Broken clients:** Any privacy-hardened browser/proxy or scripted client that strips `User-Agent` gets `400` on login and `400` on RPC verification.
3. **Weak security value:** An attacker who steals an `HttpOnly` session cookie (via proxy/MitM, device malware, or log leak) already sees the `User-Agent` header from the same HTTP request or device and trivially replays it.

#### Decision / Fix Options

- **Option A (Recommended): Downgrade UA change to a soft audit signal (like IP roaming) or remove strict UA pinning entirely.**
  - Allow empty `User-Agent` (normalize to `"unknown"` or `""`).
  - Keep recording `userAgent` on session creation for audit trails, and optionally emit a debounced `security_notice_ua_changed` audit event (just like `security_notice_ip_changed` does for IP changes) without killing valid sessions.
- **Option B: Pin only coarse browser family / OS (e.g. `Chrome/macOS`) instead of exact version string**, and still treat empty `User-Agent` gracefully instead of `400`.
- **Option C: Keep exact UA pinning** if this is an intentional strict internal-tool policy, and explicitly accept auto-update logouts (at least relax the `400` empty-UA rejection if desired).

#### Verification Criteria

- Decide A, B, or C; update `auth-session.service.ts`, `auth-two-factor.service.ts`, `http.utils.ts`, `worker/index.ts`, `worker/index.test.ts` (hijack test at lines `2220-2285`), and `docs/INTEGRATION.md` + `docs/API.md` consistently.

---

### AUD-07: Stale `user.is_locked` & `user.token_version` race conditions overwrite KV `-1` tombstones + non-atomic 2FA disable

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `worker/services/auth-two-factor.service.ts:59-61` (`rotateVersionAndSession`), `290-291` (`enforceStepUpReauth`), `318-323` (`enableTwoFactor`), `415-416` & `428-429` (`disableTwoFactor`)
  - `worker/services/auth-password.service.ts:185-187` (`changePassword` lockout branch)
  - `worker/services/auth-session.service.ts:231-235` (`logoutAll`)
  - `worker/services/admin-user.service.ts:127-129` (`forceResetPassword`), `150-161` (`disable2FA`), `193-194` (`revokeAllSessions`), `219-221` (`setAccountLockStatus(false)`)
  - `worker/repositories/user.repository.ts:84-90` (`setLockedStatus`), `134-142` (`incrementTokenVersion`), `161-180` (`disableTwoFactorAndIncrementVersion`)

#### Current Behavior & Root Cause

1. Multiple flows read `const user = await this.userRepo.findById(userId)`, then perform PBKDF2 hashing or DB updates, and then call `this.userTokenVersionRepo.syncUserVersion(userId, user.is_locked, newVersion)` using the **stale** `user.is_locked` value captured before the DB mutation.
2. Specifically, if an admin locks the user concurrently (`is_locked = 1`, KV `user_ver:<id> = -1`), any in-flight `enableTwoFactor`, `disableTwoFactor`, `changePassword` (5th failure), `logoutAll`, `forceResetPassword`, `admin.disable2FA`, or `revokeAllSessions` finishes with stale `user.is_locked === 0` and overwrites KV `user_ver:<id>` from `-1` back to a positive integer `newVersion`.
3. In `AdminUserService.setAccountLockStatus(userId, false)` (`admin-user.service.ts:219-220`), `setLockedStatus(userId, false)` does not return `token_version`, so line `220` writes the stale `user.token_version` fetched before the update—potentially regressing KV to an older `token_version` if a concurrent password reset or session revocation incremented it.
4. In `AuthTwoFactorService.enableTwoFactor` (`auth-two-factor.service.ts:320-322`) and `disableTwoFactor` (`auth-two-factor.service.ts:428-429`), the DB mutation and `token_version` increment happen in **two separate SQL statements** (and `disableTwoFactor` doesn't even use the atomic `userRepo.disableTwoFactorAndIncrementVersion()` already defined in `user.repository.ts:161`).

#### Impact / Failure Scenario

- **Resurrection of locked account in KV:** User starts `enableTwoFactor` (fetches `user` with `is_locked = 0`, enters PBKDF2). Admin locks user (`D1: is_locked = 1, KV: user_ver = -1`). `enableTwoFactor` finishes, calls `rotateVersionAndSession`, writes `KV: user_ver = newVersion` AND creates a brand-new rotated session in KV with `tokenVersion = newVersion`. Because `verifySession` trusts KV `user_ver` without hitting D1, the locked user remains authenticated for up to 24 hours!
- **Partial failure on 2FA mutation:** If `enableTwoFactor` succeeds in D1 but `rotateVersionAndSession` fails, 2FA is enabled without revoking existing sessions.

#### Decision / Fix Options

- **Option A (Recommended):**
  - Make every mutating SQL statement in `UserRepository` return `{ token_version, is_locked }` via `RETURNING token_version, is_locked` (including `incrementTokenVersion`, `setLockedStatus`, `updatePassword`, `enableTwoFactorAndIncrementVersion`, `disableTwoFactorAndIncrementVersion`).
  - For user-initiated mutations (`enableTwoFactor`, `disableTwoFactor`, `changePassword`, `logoutAll`), add `AND is_locked = 0` atomically in the SQL `WHERE` clause and combine `enableTwoFactor` / `disableTwoFactor` + `token_version = token_version + 1` + `DELETE 2fa_setup` in one atomic D1 statement/batch.
  - Always call `syncUserVersion(userId, dbResult.is_locked, dbResult.token_version)` using the fresh values returned atomically by SQLite `RETURNING`.

#### Verification Criteria

- Every call to `syncUserVersion` / `setUserVersion` uses `is_locked` and `token_version` returned atomically by the write query, never a pre-fetched `UserRecord`.
- Concurrent lock during `enableTwoFactor` / `disableTwoFactor` / `forceResetPassword` / `logoutAll` cannot overwrite `-1` in KV or issue a rotated session.

---

### AUD-08: Contradictory lockout loops revoke sessions and say "Please sign in again" while keeping counters that block the user

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `worker/services/auth-password.service.ts:164-193` (`changePassword`)
  - `worker/services/auth-two-factor.service.ts:167-182` (`verifyTwoFactorLogin`), `253-294` (`enforceStepUpReauth`), `393-420` (`disableTwoFactor`)
  - `worker/services/auth.service.ts:151-235` (`login` — never clears `pwd_change_attempts`)

#### Current Behavior & Root Cause

1. **`pwd_change_attempts:<userId>` (15-min TTL):** Shared by `changePassword` and `enforceStepUpReauth` (2FA enable/disable). On the 5th wrong current password, the backend increments `token_version` (revoking all sessions) and returns `429 "Too many failed password attempts. Please sign in again."` However, `AuthService.login()` **never clears `pwd_change_attempts:<userId>`**.
2. **`totp_attempts:<userId>` (5-min TTL):** Shared across `verifyTwoFactorLogin`, `enableTwoFactor`, and `disableTwoFactor`. On the 5th bad TOTP code in `disableTwoFactor`, the backend revokes all sessions and returns `429 "Too many failed verification attempts. Please sign in again."` — while leaving `totp_attempts:<userId> === 5`. When the user tries to sign back in, `verifyTwoFactorLogin()` checks `getTotpActionAttempts(user.id) >= 5` and **blocks them from signing in at all for 5 minutes**.

#### Impact / Failure Scenario

- User mistypes their current password 5 times on `/change-password` or `/2fa/setup` → gets logged out with `"Please sign in again."` → immediately signs in with their real password → returns to `/change-password` → still receives `429 "Too many failed password attempts. Please sign in again."` for 15 minutes even though they just signed in.
- User mistypes a TOTP code 5 times while disabling 2FA → gets logged out with `"Please sign in again."` → enters email + password → immediately gets `429` on `/2fa/verify` and cannot even sign in.

#### Decision / Fix Options

- **Option A (Recommended):**
  - Clear `pwd_change_attempts:<userId>` upon a successful password login in `AuthService.login()` (and/or `resetPassword()`), since the user just proved password possession under login's own lockout controls.
  - Separate `totp_login_attempts` from `totp_manage_attempts` **or** change the error message when revoking sessions to honestly state `"Too many failed verification attempts. Your sessions have been signed out; please wait 5 minutes before signing in again."` (Note: keeping a shared 5-minute TOTP throttle across login + disable prevents an attacker with the password from resetting TOTP guesses by re-logging in—so if keeping it shared, fix the misleading message and don't redirect blindly, or separate `enableTwoFactor` since setup uses a brand-new secret).

#### Verification Criteria

- After hitting 5 wrong passwords on `/change-password` and signing in again with the valid password, `/change-password` works instead of repeating `"Please sign in again."`.
- Error messages accurately tell the user whether they can sign in immediately or must wait N minutes.

---

### AUD-09: OAuth 2FA setup fails with `401 REAUTH_REQUIRED` after QR scan and silently redirects to `/login`

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `worker/handlers/auth-two-factor.handler.ts:32-72` (`getTwoFactorSetup`)
  - `worker/services/auth-two-factor.service.ts:17`, `242-249` (`MAX_OAUTH_2FA_REAUTH_SESSION_AGE_MS`, `enforceStepUpReauth`)
  - `src/pages/two-factor-pages.tsx:121-225` (`TwoFactorSetupPage`)

#### Current Behavior & Root Cause

1. For OAuth-only users (`hasPassword === false`), `enforceStepUpReauth()` requires `Date.now() - session.createdAt <= 15 minutes`; otherwise it throws `401` with `code: "REAUTH_REQUIRED"` and message `"Please sign in again before enabling/disabling two-factor authentication."`
2. `GET /api/auth/2fa/setup` does **not** check session age and does **not** include `reauthRequired` in `TwoFactorSetupStateData`.
3. In `TwoFactorSetupPage`, both `submitEnable()` (`line 182`) and `submitDisable()` (`line 215`) have:
   ```ts
   if (res.status === 401) {
     navigate(buildAuthPath("/login", null, "/2fa/setup"), { replace: true });
     return;
   }
   ```
   This discards `res.message` and redirects directly to `/login?redirect=/2fa/setup` with no `?error=` or notice.

#### Impact / Failure Scenario

1. An OAuth user who signed in 20 minutes ago navigates to `/2fa/setup`.
2. Page loads cleanly, displays a QR code and manual secret.
3. User scans the QR code in their authenticator app, adds the entry, types the 6-digit code, and clicks **Verify and Enable**.
4. Backend rejects with `401 REAUTH_REQUIRED`. Frontend silently teleports them to `/login` with zero explanation.
5. If more than 15 minutes pass before they finish re-authenticating, the pending `2fa_setup:<userId>` secret expires, a brand-new secret is generated, and the entry they already added to their authenticator app silently stops working.

#### Decision / Fix Options

- **Option A (Recommended):**
  - Return `reauthRequired: boolean` (computed from `!hasPassword && Date.now() - active.session.createdAt > 15 * 60 * 1000`) from `GET /api/auth/2fa/setup` (and do not generate/display a QR code until recently authenticated).
  - In `TwoFactorSetupPage`, when `reauthRequired` is true (or on `res.code === "REAUTH_REQUIRED"`), show an explicit `AuthAlert` explaining `"For your security, please sign in again before changing 2FA settings."` with a button to `/login?redirect=/2fa/setup` (or pass `?notice=reauth_required` to `/login` and display it there).

#### Verification Criteria

- An OAuth user with a >15m session visiting `/2fa/setup` is told upfront to re-authenticate before scanning a QR code.
- If a session crosses the 15m boundary mid-setup, `REAUTH_REQUIRED` displays a clear explanation rather than silently dumping the user on `/login`.

---

### AUD-10: `deriveDomainDefaults` breaks on multi-part public suffixes (`.co.uk`, `.com.tr`, `.com.au`)

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `tools/config.ts:183-207` (`deriveDomainDefaults`)
  - `tools/cli.ts:346-369` (`runInit`)
  - `tools/config.test.ts:18-41`

#### Current Behavior & Root Cause

```ts
const labels = domain.split(".").filter(Boolean);
const apexDomain = labels.length >= 2 ? labels.slice(-2).join(".") : domain;
const rawBrand = labels.length >= 2 ? (labels[labels.length - 2] ?? "app") : (labels[0] ?? "app");
```

`deriveDomainDefaults()` assumes every domain has a single-label TLD (`.com`, `.app`, `.dev`).

#### Impact / Failure Scenario

Running `pnpm cfg` with `derbent.acme.com.tr` or `derbent.acme.co.uk` suggests:

- `apexDomain`: `"com.tr"` / `"co.uk"`
- `projectName` & `workerName`: `"com-derbent"` / `"co-derbent"`
- `cookieDomain`: **`".com.tr"` / `".co.uk"`** — browsers reject Public Suffix `Domain` attributes per RFC 6265, so **no production session cookies can ever be stored and login breaks completely**!
- `resendDomain`: `"mail.com.tr"` / `"mail.co.uk"`.

Additionally, `AdminUpdateSettingsSchema` (`shared/schemas/admin.ts:57-68`) and `DerbentRawConfigSchema` (`tools/config.ts:24`) accept `".co.uk"` / `".com.tr"` as valid `cookieDomain` values without warning.

#### Decision / Fix Options

- **Option A (Recommended):** Handle common multi-part ccTLD second-level domains (e.g. `co.uk`, `org.uk`, `com.tr`, `net.tr`, `org.tr`, `com.au`, `com.br`, `co.jp`, etc.) or use a small public-suffix library (`tldts` / `psl`) in `tools/config.ts` (Node-only dev tool, zero Worker bundle impact), AND add a check in `validateDeployableConfig` / `DerbentRawConfigSchema` ensuring `domain` actually ends with `cookieDomain` (e.g. `derbent.acme.com.tr` matches `.acme.com.tr`) and `cookieDomain` is not a bare public suffix.
- **Option B:** At minimum, when `labels.length >= 3` and the penultimate label is a known 2nd-level registry (`co`, `com`, `net`, `org`, `gov`, `edu`, `ac`) under a 2-letter ccTLD (`labels[labels.length - 1].length === 2`), take `labels.slice(-3)` as `apexDomain` and `labels[labels.length - 3]` as `brand`.

#### Verification Criteria

- `deriveDomainDefaults("derbent.acme.com.tr")` returns `{ apexDomain: "acme.com.tr", brand: "acme", projectName: "acme-derbent", cookieDomain: ".acme.com.tr", resendDomain: "mail.acme.com.tr", ... }`.
- `deriveDomainDefaults("derbent.acme.co.uk")` returns `cookieDomain: ".acme.co.uk"`, `projectName: "acme-derbent"`.
- `validateDeployableConfig` / `parseDerbentConfig` rejects `cookieDomain` values that do not match `domain` (e.g. `domain: "derbent.acme.com"` with `cookieDomain: ".other.com"`).

---

### AUD-11: `--bootstrap-secrets` + production `EMAIL_QUEUE` silently black-holes all emails

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `tools/cli.ts:154-164` (`createBootstrapSecretsFile`)
  - `worker/middleware/config.middleware.ts:61-66` (trims `" "` to `undefined`)
  - `worker/utils/runtime.ts:89-99` (`EmailService` constructor receives `config.RESEND_API_KEY || ""`)
  - `worker/services/email.service.ts:77-105`, `126-146` (`sendViaResend`)
  - `worker/index.ts:261-285` (`queue()`)

#### Current Behavior & Root Cause

1. `pnpm run deploy -- --bootstrap-secrets` writes `RESEND_API_KEY: " "` so Cloudflare accepts the secret binding.
2. In production (`APP_ENV === "production"`), `configMiddleware` trims `" "` to `undefined`, and `createRuntimeServices` passes `resendApiKey = ""` to `EmailService`.
3. In `EmailService.sendVerificationEmail` / `sendPasswordResetEmail` / `sendMagicLinkEmail`:
   - Because `this.queue` (`EMAIL_QUEUE`) is defined in production, the HTTP handler immediately calls `await this.queue.send(...)` and returns `200`/`201` ("Check your inbox") **without checking whether `resendApiKey` and `resendDomain` are configured**.
   - In the queue consumer, `sendViaResend` only checks `if (!this.resendApiKey.trim()) return;` inside `if (this.isDev)`. In production, it sends `fetch("https://api.resend.com/emails", { headers: { Authorization: "Bearer " } })`, receives HTTP `401`/`403`, retries 3 times, and silently drops the message.

#### Impact / Failure Scenario

A freshly deployed production instance (using `--bootstrap-secrets`, or where `RESEND_API_KEY` was cleared/unset) accepts registrations, password resets, and magic links with `200`/`201` success messages while **every single email silently vanishes in the queue**.

#### Decision / Fix Options

- **Option A (Recommended):**
  - Check `if (!this.isDev && (!this.resendApiKey.trim() || !this.fromEmail || this.fromEmail.endsWith("@")))` **before** enqueuing in `EmailService` (throwing an explicit `AppError("Email delivery is not configured on this instance.", 503, "EMAIL_NOT_CONFIGURED")` or failing fast before creating verification/reset tokens & cooldowns).
  - In the queue consumer (`sendViaResend`), do not blindly retry permanent `4xx` configuration/auth errors (`401`/`403`/`422`) or missing `resendApiKey`—log a clear error and `ack()` (or dead-letter) instead of futilely retrying.
- **Option B:** Keep anti-enumeration uniform `200`/`201` on `forgot-password` / `magic-link/request`, but log a prominent `ERROR` upfront before enqueuing and fail fast on `register` or inside `sendViaResend` without hitting Resend's API with an empty Bearer token.

#### Verification Criteria

- Unit test: in production mode with empty/whitespace `RESEND_API_KEY`, `EmailService` never calls `fetch("https://api.resend.com/emails")` with `Authorization: Bearer `.
- Clear operational error logged (or returned) when email sending is unconfigured in production.

---

### AUD-12: Zero 2FA recovery / backup codes

- **Status:** `[ ] Open`
- **Severity:** P1 — High
- **Locations:**
  - `migrations/0001_init.sql:1-15` (`users` table — no backup/recovery codes table or column)
  - `worker/services/auth-two-factor.service.ts`
  - `worker/handlers/auth-two-factor.handler.ts`
  - `src/pages/two-factor-pages.tsx`

#### Current Behavior & Root Cause

Derbent implements TOTP 2FA enrollment, login verification, and self-service disable—all requiring a live 6-digit TOTP code—with **no backup/recovery codes** mechanism anywhere in the schema, backend, or UI.

#### Impact / Failure Scenario

Any user who loses, wipes, or breaks their phone/authenticator app is **permanently locked out** of their global SSO account across every connected app until an administrator manually invokes `DELETE /api/admin/users/:id/2fa`.

#### Decision / Fix Options

- **Option A (Recommended for production SSO):** Add single-use recovery codes (e.g. 8–10 high-entropy codes, hashed with SHA-256 / PBKDF2 at rest in a `user_recovery_codes` D1 table, shown once upon `enableTwoFactor` and regeneratable with step-up auth, accepted as an alternate input on `/2fa/verify` and `/2fa/disable`).
- **Option B (Explicitly defer / accept):** Mark `[-] Won't Fix` if Derbent is strictly for small/internal teams where admin 2FA reset via the Admin Dashboard is acceptable, and document that limitation clearly in `README.md` / `docs/API.md`.

#### Verification Criteria

- If implemented: enabling 2FA returns one-time recovery codes, each code works exactly once to complete 2FA login, codes are stored hashed (never plaintext), and disabling 2FA or deleting the user cleans up all recovery codes.

---

## P2 — Medium

### AUD-13: `LoginPage` and `RegisterPage` swallow `GET /api/auth/context` errors and reflect raw untrusted `app_id` in UI

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `src/pages/login-page.tsx:78-100`
  - `src/pages/register-page.tsx:34-55`

#### Current Behavior & Root Cause

1. Both `LoginPage` and `RegisterPage` fetch `/api/auth/context` inside `useEffect` and check:
   ```ts
   if (!cancelled && result.ok) {
     setLoadedContext({ key: contextKey, data: result.data });
   }
   ```
   When `result.ok` is `false` (e.g. `429`, `500`, or offline network error), the error is **completely discarded** and `context` stays `null`.
2. On `LoginPage`:
   - `showOAuth` (`line 152`) requires `Boolean(context && ...)`, so Google/GitHub login buttons silently disappear.
   - The Sign-Up link (`line 278`) requires `context?.allowSignups === true`, so Sign-Up silently disappears.
   - `loginsDisabled` stays `false`, so the form looks active even if logins are disabled.
3. Both pages compute `const effectiveTargetName = context?.targetAppName ?? appId;` (`login-page.tsx:97`, `register-page.tsx:54`) and render `"Continue to {effectiveTargetName}"`. While `/api/auth/context` is in flight (or permanently if it fails), any attacker-supplied query parameter like `/login?app_id=Google%20Security%20Alert` is reflected directly in the subtitle.

#### Impact / Failure Scenario

- Users hit by a transient network glitch or `429` see a degraded login page missing OAuth and Sign-Up with zero error feedback.
- UI spoofing / visual phishing via untrusted `?app_id=` strings before context resolves (or when context fails).

#### Decision / Fix Options

- **Option A (Recommended):**
  - Track context load state as a discriminated union (`loading | loaded | error`) and render an `AuthAlert` (with retry or clear message) when `/api/auth/context` fails.
  - Never reflect raw untrusted `appId` as `effectiveTargetName`—only show `"Continue to <targetAppName>"` after `/api/auth/context` validates the app against D1.

#### Verification Criteria

- Failed `/api/auth/context` requests surface an error banner rather than silently hiding OAuth/Sign-Up controls.
- Visiting `/login?app_id=UntrustedText` never displays `"UntrustedText"` in the subtitle.

---

### AUD-14: Login and 2FA session rotation never clear stale host-only `derbent_session` cookies

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `worker/handlers/auth.handler.ts:156-158` (`login`)
  - `worker/handlers/auth-magic-link.handler.ts:129-131` (`verifyMagicLink`)
  - `worker/handlers/auth-two-factor.handler.ts:109-116` (`enableTwoFactor`), `155-162` (`disableTwoFactor`), `203-205` (`verifyTwoFactorLogin`)
  - `worker/handlers/oauth.handler.ts:305-306` (`handleGitHubCallback`), `476-477` (`handleGoogleCallback`)
  - Compare with `worker/utils/runtime.ts:317-322` (`clearSessionCookies`)

#### Current Behavior & Root Cause

On logout and `changePassword`, Derbent calls `clearSessionCookies(c, config)` which emits `deleteCookie` for **both** the host-only cookie (`derbent_session` with no `Domain`) and the domain-scoped cookie (`Domain=.example.com`).

However, all 5 login paths and both 2FA rotation paths only call `setCookie(c, SESSION_COOKIE_NAME, newId, buildCookieOptions(config, ...))` (which sets `Domain=.example.com` in production). They never expire any lingering host-only `derbent_session` cookie.

#### Impact / Failure Scenario

If a browser holds a stale host-only `derbent_session` cookie (from a misconfiguration, migration, or cookie-tossing attempt), the browser continues sending **two** `derbent_session` cookies on every request with the stale host-only cookie **first**. On every request to Derbent or a consuming app, `getActiveSession()` / `verifySession()` tries the dead host-only cookie first, paying an extra KV read + failed lookup on every single request until the stale cookie expires.

#### Decision / Fix Options

- **Option A (Recommended):** Create a helper `setSessionCookie(c, config, sessionId, maxAge)` in `worker/utils/runtime.ts` (or `cookie.ts`) that, whenever `config.APP_ENV === "production" && config.COOKIE_DOMAIN`, emits `deleteCookie(c, SESSION_COOKIE_NAME, buildHostCookieOptions(config))` alongside `setCookie(c, SESSION_COOKIE_NAME, sessionId, buildCookieOptions(config, maxAge))`. Use it in all 7 places.

#### Verification Criteria

- In production mode with `COOKIE_DOMAIN`, login and 2FA rotation responses emit both a host-only `Max-Age=0` expiration for `derbent_session` and the new `Domain=.example.com` `derbent_session` cookie.

---

### AUD-15: `UserRepository.verifyEmail` and `updatePassword` misreport deleted users as `403 "account locked"`

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `worker/repositories/user.repository.ts:41-64` (`verifyEmail`)
  - `worker/repositories/user.repository.ts:114-126` (`updatePassword`)

#### Current Behavior & Root Cause

When called with `requireUnlocked = true`, both queries execute `UPDATE users SET ... WHERE id = ? AND is_locked = 0`. When `0` rows match (`!result` or `meta.changes === 0`), both unconditionally throw:

```ts
new AppError("This account has been locked. Please contact support.", 403);
```

SQLite cannot distinguish "row exists with `is_locked = 1`" from "row no longer exists (deleted concurrently)" from a `0`-row update alone.

#### Impact / Failure Scenario

If a user is deleted while a `resetPassword`, `changePassword`, or `verifyEmail` request is in flight (between `findById` and `updatePassword`), the caller receives `403 "This account has been locked. Please contact support."` instead of `400`/`404` ("User not found" / "link invalid").

#### Decision / Fix Options

- **Option A (Recommended):** On `0` rows updated when `requireUnlocked === true`, run `const current = await this.findById(userId)` on that rare error path: if `!current`, throw `404` (or `400` invalid link); if `current.is_locked === 1`, throw `403 "This account has been locked. Please contact support."`. Zero overhead on the happy path.

#### Verification Criteria

- Unit test: `userRepo.updatePassword("deleted-id", "hash", true)` and `userRepo.verifyEmail("deleted-id", "hash", true)` throw a non-locked error (`404`/`400`), while a locked user still throws `403` locked.

---

### AUD-16: Brittle `isInternalServiceBindingAdminFetch` rejects forwarded headers and duplicates `adminFetch()` RPC

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `worker/index.ts:199-221` (`isInternalServiceBindingAdminFetch`), `230-243` (`fetch` and `adminFetch`)
  - `docs/ADMIN.md:14`

#### Current Behavior & Root Cause

Derbent exposes two ways to call `/api/admin/*` over a Service Binding:

1. `DERBENT_SERVICE.adminFetch(request)` — a dedicated `WorkerEntrypoint` RPC method that is physically unreachable from public HTTP.
2. `DERBENT_SERVICE.fetch(request)` — routed inside `fetch()` via `isInternalServiceBindingAdminFetch()`, which checks:
   ```ts
   if (request.headers.has("cf-ray") || request.headers.has("cf-connecting-ip")) {
     return false;
   }
   return parsedUrl.hostname === "auth.internal" || parsedUrl.hostname === "derbent.internal";
   ```

#### Impact / Failure Scenario

- Any Admin Dashboard Worker using `DERBENT_SERVICE.fetch(new Request("https://auth.internal/api/admin/...", { headers: incomingReq.headers }))` (a very common pattern) automatically forwards `cf-ray` and `cf-connecting-ip`, silently failing the heuristic and receiving `404 NOT_FOUND`.
- Maintaining a header-absence heuristic inside public `fetch()` adds unnecessary security surface when `adminFetch()` already gives a clean, unambiguous, physically isolated RPC transport.

#### Decision / Fix Options

- **Option A (Recommended):** In production, remove the `auth.internal` / `derbent.internal` `fetch()` bypass and require `DERBENT_SERVICE.adminFetch(req)` exclusively (keeping `http://localhost:<port>/api/admin/*` in `APP_ENV === "development"` for local dev). Update `docs/ADMIN.md` accordingly.
- **Option B:** If backward compatibility with `fetch("https://auth.internal/...")` is still needed, document explicitly in `docs/ADMIN.md` that callers MUST NOT forward `cf-ray`/`cf-connecting-ip` headers and prefer `adminFetch()`.

#### Verification Criteria

- Production `/api/admin/*` routing has one clear, documented contract with no surprising `404`s.

---

### AUD-17: Frontend state bugs: false logout toast, un-scrubbed query banners, and hardcoded build-time `APP_NAME`

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `src/pages/dashboard-page.tsx:123`, `135-185` (`fetchDashboard`, duplicate `useEffect` fetch, `handleLogout`)
  - `src/pages/login-page.tsx:66-67`, `98`, `174-175`
  - `src/components/auth-shell.tsx:66` (default `appName = __DERBENT_APP_NAME__`)
  - 8 pages omitting `appName`: `src/pages/magic-link-pages.tsx`, `src/pages/password-pages.tsx`, `src/pages/two-factor-pages.tsx`, `src/pages/verify-pages.tsx`, `src/app.tsx`

#### Current Behavior & Root Cause

1. **False logout success toast (`dashboard-page.tsx:171-185`):** `handleLogout()` calls `POST /api/auth/logout`, then `await fetchDashboard()`, then unconditionally fires `toastManager.add({ title: toastTitle, type: "success" })`. If `fetchDashboard()` fails (e.g. `429`), `error` is set, `dashboard` state STILL shows the user as logged in, **and** a green `"Signed out"` toast pops up.
2. **Duplicate fetch logic (`dashboard-page.tsx:135-169`):** `fetchDashboard` and the `useEffect` loader duplicate the exact same fetch/state logic.
3. **Un-scrubbed `?success=` and `?error=` params (`dashboard-page.tsx:123`, `login-page.tsx:66-67`):** Refreshing `/` after enabling 2FA keeps showing `"Two-Factor Authentication was successfully enabled."` indefinitely. On `LoginPage`, submitting an invalid password after `?success=email_verified` displays **both** a green `"Email verified successfully"` banner and a red `"Invalid email or password"` banner simultaneously.
4. **Inconsistent dynamic `APP_NAME`:** `DashboardPage`, `LoginPage`, and `RegisterPage` pass `appName` from the API (reflecting dynamic D1 `APP_NAME`), while all 8 other pages + 404 render compile-time `__DERBENT_APP_NAME__`.

#### Decision / Fix Options

- **Option A (Recommended):**
  - On successful `POST /api/auth/logout` / `logout-all`, immediately clear `session` in local `dashboard` state (`setDashboard((prev) => prev ? { ...prev, session: null } : prev)`) instead of burning an extra `GET /api/auth/dashboard` request (or check `fetchDashboard()` return boolean before showing toast).
  - Capture `?success=` / `?error=` into initial state and scrub them from the URL (or hide `querySuccess` once `formError !== null`).
  - Either provide a tiny shared app-config fetch/store (or include `appName` in responses / fetch once at app root) so dynamic `APP_NAME` is consistent across all pages—or acknowledge `APP_NAME` as build-time for UI chrome and document it.

#### Verification Criteria

- Logout never shows a green success toast while leaving the signed-in user rendered on screen.
- Submitting a failed login clears any stale `?success=` banner; refreshing `/` does not replay old `?success=` notices.
- Dynamic `APP_NAME` displays consistently across pages (or behavior is explicitly documented).

---

### AUD-18: `pnpm cfg` silently wipes config fields on reconfigure and ignores bootstrap script failures

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `tools/cli.ts:442-463` (`runInit` constructing `rawConfig`)
  - `tools/cli.ts:477-481` (`runBootstrap` ignoring `runPnpmScript` return values)

#### Current Behavior & Root Cause

1. When re-running `pnpm cfg` on an existing `derbent.config.json` and choosing `"Reconfigure and overwrite it?"`, `rawConfig` (`tools/cli.ts:442-463`) only populates `appName`, `description`, `domain`, `cookieDomain`, `resendDomain`, `devPort`, and `cloudflare.{profile, workerName, d1, kv, emailQueue, rateLimitNamespace}`.
2. Any existing `tagline`, `cloudflare.cron`, `cloudflare.rateLimit`, or `defaults` (`useDynamicConfig`, `allowSignups`, `allowLogins`, `auditLogRetentionDays`) are **silently discarded**.
3. Lines `478-480`:
   ```ts
   if (runBootstrap) {
     runPnpmScript("cf-typegen");
     runPnpmScript("db:migrate:local");
   }
   ```
   Both return values (`boolean`) are ignored; if `cf-typegen` or `db:migrate:local` fails, `pnpm cfg` proceeds as if everything succeeded and offers to deploy to production.

#### Decision / Fix Options

- **Option A (Recommended):**
  - When `existing` config exists, preserve `existing.tagline` (if customized), `existing.cloudflare.cron`, `existing.cloudflare.rateLimit`, and `existing.defaults` into `rawConfig` (only omitting if equal to defaults or keeping whatever was explicitly in the raw file).
  - Check the return values of `runPnpmScript("cf-typegen")` and `runPnpmScript("db:migrate:local")`, print a clear error, and abort/skip the deploy prompt if either fails.

#### Verification Criteria

- Re-running `pnpm cfg` on a config with custom `tagline`, `cloudflare.cron`, `cloudflare.rateLimit`, and `defaults` preserves those fields.
- Failing `cf-typegen` or `db:migrate:local` stops cleanly instead of offering production deploy.

---

### AUD-19: `cloudflare.profile` ignored by `pnpm dev`/`pnpm build`; `cloudflare.config.ts` not type-checked; `package.json` coupling

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `package.json:7-16` (`dev`, `build`, `cf-typegen` scripts)
  - `tsconfig.node.json:23` (`include: ["vite.config.ts", "vitest.config.ts", "tools"]`)
  - `tools/config.ts:156-176` (`readProjectName`, `resolveSecretsEnvDir`)
  - `tools/cli.ts:116-123` (`updatePackageJsonName`)

#### Current Behavior & Root Cause

1. **`cloudflare.profile` ignored:** `tools/cli.ts` forwards `--profile <profile>` for `cfg`, `migrate`, and `deploy`, but `package.json` runs `cf dev`, `cf workers types`, and `cf build` directly without reading `derbent.config.json`'s `cloudflare.profile`. Multi-account Cloudflare users hit the wrong profile on `pnpm dev` / `pnpm build`.
2. **`cloudflare.config.ts` excluded from TypeScript checking:** `tsconfig.node.json` omits `cloudflare.config.ts`, so `tsc -b` (and `pnpm build` / `pnpm run deploy`) **never type-checks `cloudflare.config.ts`**.
3. **Unnecessary `package.json` mutation:** `resolveSecretsEnvDir()` reads `package.json` `"name"` instead of `derbent.config.json`'s `cloudflare.workerName`. That forces every clone to edit tracked `package.json` line 2 (right next to `"version"`, increasing git merge-conflict surface on upstream syncs) even though `derbent.config.json` already exists specifically to isolate instance config.

#### Decision / Fix Options

- **Option A (Recommended):**
  - Add `"cloudflare.config.ts"` to `tsconfig.node.json`'s `include` array (ensure it compiles cleanly under `tsc -b`).
  - Route `dev`, `cf-typegen`, and `build` through `tools/cli.ts` (or a small `cf` wrapper subcommand) so `cloudflare.profile` is honored everywhere.
  - Decide on `resolveSecretsEnvDir()`: either derive from `derbent.config.json` (`cloudflare.workerName`, falling back to `package.json` `"name"` when fallback config is active) so clones don't need to mutate `package.json`, **or** keep `package.json` `"name"` if existing clones already store secrets under `~/.esrar/<pkg-name>/` (breaking change warning for existing clones!).

#### Verification Criteria

- Introducing a type error in `cloudflare.config.ts` causes `pnpm build` / `tsc -b` to fail.
- Setting `cloudflare.profile` in `derbent.config.json` applies consistently to `dev`, `build`, `cf-typegen`, `migrate`, and `deploy`.

---

### AUD-20: Dead OAuth linking code (~75 LOC), ~200 LOC copy-pasted OAuth handlers, and public `state` leak

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `worker/handlers/oauth.handler.ts:127-490` (`handleGitHubLogin`, `handleGitHubCallback`, `handleGoogleLogin`, `handleGoogleCallback`)
  - `worker/services/auth.service.ts:241-329` (`loginWithOAuth` `linkUserId` branch)
  - `worker/repositories/token.repository.ts:35-42` (`OAuthStateTokenSchema.linkUserId`)
  - `worker/index.test.ts:1764-1782`, `2113-2132`

#### Current Behavior & Root Cause

1. **Unreachable linking code:** Both `handleGitHubLogin` (`L143`) and `handleGoogleLogin` (`L333`) reject `?intent=link`, always persist `linkUserId: null`, reject `storedState.linkUserId !== null` on callback (`L226`, `L417`), and hardcode `null` when calling `loginWithOAuth(..., null)`. Yet `AuthService.loginWithOAuth` keeps 75 lines of unreachable `if (linkUserId !== null)` code—including `if (linkUser.two_factor_enabled === 1) throw TWO_FACTOR_REQUIRED` with no 2FA linking mechanism—and `worker/index.test.ts` unit-tests the unreachable code path directly.
2. **Verbatim duplication:** `handleGitHubLogin`/`handleGitHubCallback` and `handleGoogleLogin`/`handleGoogleCallback` duplicate ~200 lines of state creation, cookie handling, origin resolution, 2FA challenge handling, session creation, and error redirection.
3. **Leaking `appId`/`redirect` in public `state`:** Both handlers encode `{ appId, redirect, nonce }` into the URL `state` parameter sent to GitHub/Google (`L168`, `L358`), leaking internal app IDs and return URLs to third-party providers even though `appId` and `redirect` are already stored server-side in D1 (`saveOAuthStateToken`). `state` only needs to carry the opaque `nonce`.
4. **Silent drop of unknown `app_id`:** `handleGitHubLogin`/`handleGoogleLogin` call `resolveTargetApp(..., strictAppId = false)`, silently ignoring nonexistent `app_id` values instead of rejecting them consistently with `POST /api/auth/login`.
5. **Product gap:** Because linking is disabled and email auto-linking is blocked, password users can never link GitHub/Google and OAuth users can never link another provider or set a password.

#### Decision / Fix Options

- **Option A (Clean up now, remove dead linking):**
  - Refactor `OAuthHandler` around a shared provider config/flow (cutting ~180 lines of duplication).
  - Send only `nonce` (an opaque random string) in OAuth `state`; read `appId` and `redirect` strictly from server-side `storedState`.
  - Delete the unreachable `linkUserId` parameter/branch from `AuthService.loginWithOAuth`, `OAuthStateTokenSchema`, `OAuthHandler`, and its dead unit tests.
- **Option B (Actually implement secure OAuth linking):**
  - Refactor `OAuthHandler` + keep `state` opaque, AND build a proper CSRF-protected `POST /api/auth/oauth/link/:provider` endpoint with step-up re-auth (password + TOTP if 2FA enabled) and UI in `/` account settings.

#### Verification Criteria

- Zero unreachable `linkUserId` code (or fully wired, CSRF/step-up-protected linking flow).
- OAuth `state` sent to GitHub/Google contains only an opaque nonce (no `appId` or `redirect` plaintext).
- GitHub and Google handlers share one unified initiation/callback implementation.

---

### AUD-21: `PBKDF2_ITERATIONS` configuration theater across 11 files for a hardcoded `100000` constant

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `cloudflare.config.ts:44`
  - `shared/schemas/admin.ts:21`, `206-214` (`isIntegerInRange(val, 100000, 100000)`)
  - `worker/types/models.ts:81`
  - `worker/middleware/config.middleware.ts:48`, `68`
  - `worker/services/admin-settings.service.ts:26`, `57`, `96`
  - `worker/utils/runtime.ts:29-30`, `60-66`, `102`, `117`, `131`
  - `worker/utils/crypto.ts:10-11`, `82-87`, `158-167` (`hashPassword`, `needsRehash`)
  - `worker/services/auth.service.ts:45`, `63`, `90`, `228-235`
  - `worker/services/auth-password.service.ts:19`, `33`
  - `worker/services/admin.service.ts:40`, `53`
  - `worker/services/admin-user.service.ts:34`, `47`

#### Current Behavior & Root Cause

Cloudflare Workers Web Crypto caps `PBKDF2` at `100000` iterations, and Derbent sets `MIN_PBKDF2_ITERATIONS = 100000` and `MAX_WORKERS_PBKDF2_ITERATIONS = 100000`. As a result:

- `AdminUpdateSettingsSchema` rejects every value except `""`, `null`, or `"100000"`.
- `parseHashIterations()` always returns `100000`.
- `hashPassword()` clamps its argument to `[100000, 100000]`.
- Yet `PBKDF2_ITERATIONS` is still plumbed through env bindings, D1 dynamic config, Admin API GET/PATCH, 4 service constructors, and `docs/ADMIN.md`.

#### Decision / Fix Options

- **Option A (Recommended):** Replace the fake configurable setting with a single `export const PBKDF2_ITERATIONS = 100_000` constant in `worker/utils/crypto.ts`, remove `PBKDF2_ITERATIONS` from `cloudflare.config.ts`, `AdminUpdateSettingsSchema`, `DerbentConfig`, `AdminSettingsService`, and constructor parameters (keeping `needsRehash` in `verifyPassword`/`login` only to upgrade any legacy `< 100000` hashes already in existing databases).
- **Option B (If stronger hashing is desired):** Keep `pbkdf2_sha256` verification for legacy hashes, or evaluate multi-round PBKDF2 / Argon2id (noting Workers CPU time limits), and still remove the useless runtime setting.

#### Verification Criteria

- No configurable setting or env var exists whose only legal value is a single constant; legacy `< 100000` hashes still verify and auto-upgrade to `100000` on login.

---

### AUD-22: Hot-path performance waste (18-object per-request DI, double KV/JSON parsing, full-SVG loads, extra D1 reads)

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `worker/index.ts:67-77` (`attachCoreMiddleware` running `configMiddleware` + `createRuntimeServices` on `"*"`, including `/api/health` and 404s)
  - `worker/index.ts:407-415` (`logoutSession` RPC reading KV twice per session cookie)
  - `worker/utils/crypto.ts:327-341` (`decryptKV` double JSON + Valibot parse)
  - `worker/repositories/app.repository.ts:48-98` (`findById` calls `findAll()`, loading & Valibot-validating all apps + 16 KB SVGs)
  - `worker/handlers/auth.handler.ts:48-57` (`getDashboard` queries D1 `users` on every load solely for immutable `hasPassword`)
  - `src/pages/password-pages.tsx:242` (`ChangePasswordPage` fetches `/api/auth/dashboard`—loading all apps & SVGs—just to read `session.hasPassword`)

#### Current Behavior & Root Cause

1. Every request to `app` (including `GET /api/health` and every `404`) runs `configMiddleware()` and instantiates all 18 repository/service objects in `createRuntimeServices()`.
2. `logoutSession` RPC calls `services.sessionRepo.get(sessionId)` (KV GET #1), then `services.authService.logout(sessionId)` which calls `this.sessionRepo.get(sessionId)` again (KV GET #2) solely because `logout()` returns `Promise<void>` instead of `Promise<boolean>`.
3. `decryptKV()` parses JSON + validates `EncryptedPayloadSchema`, then passes the raw JSON string to `decryptAesGcmJsonWithKeyRing()`, which parses JSON + validates `EncryptedPayloadSchema` a second time.
4. `AppRepository.findById()` loads every app record including raw 16 KB SVGs from one KV entry and Valibot-validates the entire array on every isolate cache miss (5s).
5. `AuthHandler.getDashboard()` executes a D1 `SELECT * FROM users WHERE id = ?` on every dashboard load solely to compute `hasPassword = !user.phash.startsWith("OAUTH:")`—an immutable property that can be stored directly in the KV `Session` object. And `ChangePasswordPage` calls `/api/auth/dashboard` (dragging all apps + SVGs over the wire) purely to check `session.hasPassword`.

#### Decision / Fix Options

- **Option A (Recommended — clean incremental wins):**
  1. Make `authService.logout(sessionId)` return `Promise<boolean>` (true if a session existed and was deleted) and remove the duplicate `sessionRepo.get` in `worker/index.ts:409`.
  2. Have `decryptAesGcmJsonWithKeyRing` accept an already-parsed payload object (or let `decryptKV` parse once and select purpose/mode cleanly).
  3. Store `hasPassword: boolean` in `Session` (optional/default `true` for backward compatibility with in-flight sessions) so `getDashboard` needs **zero** D1 queries in steady state, and add a lightweight `GET /api/auth/session` (or query flag) for `ChangePasswordPage` instead of fetching all apps/SVGs.
  4. Move `createRuntimeServices` out of `/api/health` (or lazily instantiate only the service needed per route group, and avoid running `configMiddleware` on 404s).
  5. Consider splitting app metadata (without `icon` SVG) from dashboard icon rendering, or caching apps without re-running Valibot on every 5s isolate expiry if `apps` grows.

#### Verification Criteria

- `logoutSession` performs 1 KV read per candidate cookie instead of 2.
- `decryptKV` parses JSON once.
- `GET /api/auth/dashboard` executes 0 D1 queries when KV caches are warm.
- `GET /api/health` does not construct `AdminService`/`AuthService`/repositories.

---

### AUD-23: Spurious and out-of-order `"logout"` audit logs on login, password change, and `logout-all`

- **Status:** `[ ] Open`
- **Severity:** P2 — Medium
- **Locations:**
  - `worker/utils/runtime.ts:297-311` (`clearCurrentSessions` calls `authService.logout`)
  - `worker/handlers/auth.handler.ts:156` (`login`)
  - `worker/handlers/auth-magic-link.handler.ts:129` (`verifyMagicLink`)
  - `worker/handlers/auth-two-factor.handler.ts:203` (`verifyTwoFactorLogin`)
  - `worker/handlers/oauth.handler.ts:305`, `476` (GitHub/Google callbacks)
  - `worker/handlers/auth-password.handler.ts:96` (`changePassword`)
  - `worker/handlers/auth-session.handler.ts:71-80` (`logoutAll`)

#### Current Behavior & Root Cause

`clearCurrentSessions(c)` calls `authService.logout(existingSessionId)`, which both deletes the KV key **and** writes a `"logout"` row to `audit_logs`. Because `clearCurrentSessions` is called **after** `authService.login(...)` / `changePassword(...)` / `logoutAll(...)`:

- Re-authenticating while holding an old cookie logs `login_success` followed chronologically by `logout` (making the audit trail appear as if the user logged in and immediately logged out).
- `changePassword` logs `password_changed` + a redundant `logout`.
- `logoutAll` logs `logout_all_devices` + a redundant `logout`.

#### Decision / Fix Options

- **Option A (Recommended):** Add an optional `recordAudit = true` parameter to `authService.logout(sessionId, recordAudit)` (or a dedicated `deleteSession(sessionId)` method) and pass `recordAudit = false` from `clearCurrentSessions` and `logoutAll` cleanup loops.

#### Verification Criteria

- Re-login, `changePassword`, and `logoutAll` delete old KV sessions without writing spurious `"logout"` audit entries.
- Explicit `POST /api/auth/logout` and RPC `logoutSession()` continue writing `"logout"` audit entries.

---

## P3 — Low

### AUD-24: Redundant & missing D1 indexes on `audit_logs`

- **Status:** `[ ] Open`
- **Severity:** P3 — Low
- **Locations:**
  - `migrations/0001_init.sql:31-35`
  - `worker/repositories/audit-log.repository.ts:127-132` (`findByUserId`)

#### Current Behavior & Root Cause

1. `migrations/0001_init.sql` creates both `idx_audit_logs_created_at(created_at)` and `idx_audit_logs_created_at_action(created_at, action)`. In SQLite, `(created_at)` is a strict leftmost prefix of `(created_at, action)` and is completely redundant—maintaining an extra B-tree on every `audit_logs` insert/update/prune.
2. `AuditLogRepository.findByUserId` executes `SELECT * FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?`, but only `idx_audit_logs_user_id(user_id)` exists (forcing a temp B-tree sort for users with many logs).

#### Decision / Fix Options

- **Option A (Recommended):** Add a new migration `migrations/0002_audit_log_indexes.sql` (do not edit `0001_init.sql` if existing remote DBs have already applied it!) that runs:
  ```sql
  DROP INDEX IF EXISTS idx_audit_logs_created_at;
  CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id_created_at ON audit_logs(user_id, created_at);
  DROP INDEX IF EXISTS idx_audit_logs_user_id;
  ```
  (Since `(user_id, created_at)` also covers all `(user_id)` lookups including `countByUserId` and `anonymizeByUserId`.)

#### Verification Criteria

- `EXPLAIN QUERY PLAN` in SQLite shows `SEARCH audit_logs USING INDEX idx_audit_logs_user_id_created_at` with no `USE TEMP B-TREE FOR ORDER BY`, and `prune`/`findMany` use `idx_audit_logs_created_at_action`.

---

### AUD-25: Security header drift between `public/_headers` and `worker/index.ts`

- **Status:** `[ ] Open`
- **Severity:** P3 — Low
- **Locations:**
  - `public/_headers:1-9`
  - `worker/index.ts:48-61`

#### Current Behavior & Root Cause

Cloudflare Static Assets `_headers` only applies to static asset responses, whereas `runWorkerFirst: ["/api", "/api/*", "/auth/*"]` serves Worker responses using Hono's `secureHeaders()`. Currently they disagree:

- `Referrer-Policy`: `public/_headers` sets `no-referrer`, while `worker/index.ts:53` explicitly weakens Hono's default (`no-referrer`) to `strict-origin-when-cross-origin`.
- `Strict-Transport-Security`: `public/_headers` sets `max-age=31536000; includeSubDomains` (1 year), while `worker/index.ts` inherits Hono's default `max-age=15552000; includeSubDomains` (180 days).
- `Permissions-Policy`: set in `public/_headers` (`camera=(), microphone=(), geolocation=()`), omitted on Worker responses.

#### Decision / Fix Options

- **Option A (Recommended):** Align `worker/index.ts` `secureHeaders()` with `public/_headers`: use `referrerPolicy: "no-referrer"`, `strictTransportSecurity: "max-age=31536000; includeSubDomains"`, and matching `permissionsPolicy` (`camera: [], microphone: [], geolocation: []`).

#### Verification Criteria

- `GET /api/health` and `GET /auth/*` return `Referrer-Policy: no-referrer` and `Strict-Transport-Security: max-age=31536000; includeSubDomains` matching `public/_headers`.

---

### AUD-26: Monolithic 2,475-line `worker/index.test.ts` backed by a 390-line fake string-matching SQL mock + zero frontend tests

- **Status:** `[ ] Open`
- **Severity:** P3 — Low
- **Locations:**
  - `worker/index.test.ts:168-558` (`createMockDb` using `normalizedSql.startsWith(...)`)
  - Entire `src/` directory (0 test files)

#### Current Behavior & Root Cause

1. All 37 worker tests live in a single 2,475-line file (`worker/index.test.ts`) backed by a hand-written ~390-line fake D1 mock (`createMockDb`) that matches queries via `normalizedSql.startsWith(...)` and silently returns `null` or `{ success: true, meta: { changes: 0 } }` for any unrecognized SQL.
2. Consequently, real SQLite semantics, constraints, migrations (`migrations/0001_init.sql`), `ON CONFLICT` clauses, `LIKE ... ESCAPE '\\'`, `AdminService` stats/trends/pagination/user-deletion batches, `SettingsRepository` D1 queries, `AuditLogRepository.prune`, and `OAuthHandler` callback token exchanges are never verified against an actual SQLite engine.
3. There are zero unit/component tests for `src/` (`router.ts`, `api-client.ts`, `qr-code.ts`, pages).

#### Decision / Fix Options

- **Option A (Recommended):**
  - Replace `createMockDb` with a real in-memory SQLite D1 adapter (e.g. Node 22+ built-in `node:sqlite` `DatabaseSync(":memory:")` running `migrations/0001_init.sql` directly—zero extra npm deps!) or Cloudflare's official Vitest pool.
  - Split `worker/index.test.ts` by domain (`auth.test.ts`, `admin.test.ts`, `oauth.test.ts`, `crypto-utils.test.ts`) and add targeted tests for `src/utils/` (`router.ts`, `qr-code.ts`, `api-client.ts`).
- **Option B:** Keep the current Vitest setup, swap only `createMockDb` to `node:sqlite` applying `migrations/*.sql` so every SQL query in the codebase is genuinely executed, and add missing coverage for `AdminService`, `SettingsRepository`, and `OAuthHandler`.

#### Verification Criteria

- Tests execute `migrations/0001_init.sql` against real SQLite; breaking any SQL syntax or schema column fails `pnpm test`.
- `AdminService` (stats, trends, pagination, settings, deleteUser) and `OAuthHandler` callbacks are covered by tests.

---

### AUD-27: Hand-rolled 680-line QR encoder (`quietZone = 2`) and 307-line regex SVG sanitizer

- **Status:** `[ ] Open`
- **Severity:** P3 — Low
- **Locations:**
  - `src/utils/qr-code.ts:1-680`
  - `src/components/qr-code.tsx:35` (`const quietZone = 2;`)
  - `shared/utils/svg.ts:1-307`

#### Current Behavior & Root Cause

1. `src/utils/qr-code.ts` hand-rolls 680 lines of GF(256) Reed-Solomon QR encoding (capped at Version 12 / 287 bytes—an `otpauth://` URI with a long `appName` + long email can exceed Version 12).
2. `src/components/qr-code.tsx:35` sets `quietZone = 2`, whereas ISO/IEC 18004 specifies a minimum **4-module** quiet zone (the outer `p-2 bg-white` wrapper helps visually, but the SVG itself violates spec).
3. `shared/utils/svg.ts` hand-rolls a 307-line regex XML/SVG parser and CSS-value blocklist (`FORBIDDEN_CSS_TOKENS`). Custom regex sanitizers for SVG/CSS are notoriously brittle maintenance liabilities.

#### Decision / Fix Options

- **Option A:** Fix `quietZone = 4` in `src/components/qr-code.tsx` (1-line fix) and decide whether to replace `src/utils/qr-code.ts` with a tiny battle-tested zero-dep QR encoder (e.g. `uqr` / `lean-qr` / `qrcode`) supporting Versions 1–40, or keep it if zero-dependency bundle minimalism is preferred (add QR round-trip decode tests if keeping it).
- **Option B (SVG):** Either keep the strict allowlist in `shared/utils/svg.ts` (since only admins can write `apps.icon`) and consider stripping `xmlns:xlink` (unused since `xlink:href` is disallowed) + rendering app icons inside `<img src="data:image/svg+xml;..." />` (which executes **zero** scripts and has **zero** DOM access in browsers, eliminating Stored XSS completely without `dangerouslySetInnerHTML`!)—note: `<img src="data:image/svg+xml,...">` works with existing `img-src 'self' data:` in `public/_headers`, though `currentColor` inheritance stops working for monochrome icons.

#### Verification Criteria

- `QrCode` renders with a 4-module quiet zone (`quietZone = 4`).
- If switching libraries or rendering via `<img>`, verify CSP compatibility and dark/light theme icon coloring.

---

### AUD-28: Dead code, unused `verification_required` union variant, and 7 unused `ui/components/` files

- **Status:** `[ ] Open`
- **Severity:** P3 — Low
- **Locations:**
  - **Dead `verification_required` status:**
    - `shared/schemas/auth.ts:247-253` (`LoginResultDataSchema`)
    - `src/pages/login-page.tsx:139-141`
    - `src/pages/magic-link-pages.tsx:192-196`
    - `docs/API.md:24`
  - **Dead backend/shared symbols:**
    - `shared/schemas/auth.ts:157-160` (`TwoFactorCodeInputSchema`, `TwoFactorCodeInput`)
    - `worker/repositories/settings.repository.ts:26` (`update`), `38` (`delete`), `130` (`invalidateCache` — unless wired up by **AUD-03**)
    - `worker/repositories/token.repository.ts:211` (`hasActiveToken`), `346` (`getResetTokenData`), `411` (`hasLoggedIpChangeNotice`), `416` (`markIpChangeNoticeLogged`), `604` (`isTotpCodeUsed`), `608` (`markTotpCodeUsed`)
    - `worker/repositories/token.repository.ts:458`, `472` (`prepareDeleteUserArtifacts` deletes dead plaintext key `verify_email_cd:${userId}` even though `tryAcquireVerificationEmailCooldown` hashes keys with SHA-256)
    - `worker/repositories/login-attempt.repository.ts:48` (`getAttempts`), `52` (`getEmailAttempts`), `95` (`clearIpAttempts` — unless wired up by **AUD-05**)
    - `worker/repositories/audit-log.repository.ts:86` (`anonymizeByUserId`)
    - `worker/repositories/user-token-version.repository.ts:43` (`clearUserVersion`)
    - `worker/utils/cookie.ts:116` (`parseCookieHeader`)
    - `worker/utils/crypto.ts:279`, `301` (`"auto-json-version"` mode in `decryptAesGcmJsonWithKeyRing`)
    - `worker/utils/totp.ts:50` (`generateSecret` is unnecessarily `async` with no `await`)
    - `src/utils/router.ts:94` (`scrubSearchParam` — unless wired up by **AUD-17**)
  - **Unused UI kit files (~460 LOC) & variants:**
    - `ui/components/card.tsx` (65 lines)
    - `ui/components/checkbox.tsx` (34 lines)
    - `ui/components/popover.tsx` (77 lines)
    - `ui/components/select.tsx` (131 lines)
    - `ui/components/slider.tsx` (67 lines)
    - `ui/components/switch.tsx` (31 lines)
    - `ui/components/tabs.tsx` (58 lines)
    - `src/variants.ts:3`, `19` (`NodeFrameVariants.Featured`, `NodePortTones.Muted`) and corresponding branches in `src/components/node-frame.tsx:79-80`, `153`

#### Current Behavior & Root Cause

Accumulated leftovers from refactors (e.g. migrating cooldowns to atomic `tryAcquireCooldown`, removing `verification_required` in favor of `403 EMAIL_NOT_VERIFIED`, copying a full template `ui/` library into a small auth SPA).

#### Decision / Fix Options

- **Option A (Recommended):** Remove all confirmed dead backend/shared/router code and the dead `verification_required` variant (plus `docs/API.md:24`). Decide explicitly whether to keep the 7 unused `ui/components/*.tsx` files as a shared template design system or prune them to match what Derbent actually renders.

#### Verification Criteria

- `pnpm build && pnpm test && pnpm lint && pnpm fmt:check` pass cleanly after pruning.

---

### AUD-29: Repo hygiene & failing `pnpm fmt:check` (committed internal agent skill + stale `ai/` prompt files)

- **Status:** `[ ] Open`
- **Severity:** P3 — Low
- **Locations:**
  - `skills/system/run-workflow/SKILL.md` (tracked in git!)
  - `src/components/diamond-dot-matrix.tsx` (currently fails `oxfmt --check`)
  - `ai/` (gitignored local folder containing `instructions-start.md`, `instructions-end.md`, `UI.md`)

#### Current Behavior & Root Cause

1. `skills/system/run-workflow/SKILL.md` is an unrelated internal Antigravity workflow skill accidentally committed to the repository (`git ls-files skills/` confirms it is tracked).
2. Running `pnpm fmt:check` currently exits with code `1` because `skills/system/run-workflow/SKILL.md` and `src/components/diamond-dot-matrix.tsx` fail `oxfmt --check`.
3. The local gitignored `ai/` folder contains obsolete Zed copy-paste instructions (`<<<FILE:path>>>`, `"DON'T IMPLEMENT ANYTHING YET"`), and `ai/UI.md:7` prescribes `Inter` while the actual app loads `Geist` (`index.html:25`, `src/styles/theme.css:6`).

#### Decision / Fix Options

- **Option A (Recommended):**
  - `git rm -r skills/` to remove the accidentally committed internal skill file.
  - Run `pnpm fmt` to fix `src/components/diamond-dot-matrix.tsx` so `pnpm fmt:check` passes.
  - Clean up or update the local gitignored `ai/` folder if you still use it in Zed.

#### Verification Criteria

- `git ls-files skills/` returns empty.
- `pnpm fmt:check` exits `0`.
