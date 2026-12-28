# Public Auth API & Security Architecture

This document covers Derbent's public SPA Auth & OAuth endpoints and its core security architecture.

- For Service-Binding-only Admin endpoints (`/api/admin/*`), see [ADMIN.md](./ADMIN.md).
- For consuming Worker RPC integration (`verifySession`, `logoutSession`, `adminFetch`), see [INTEGRATION.md](./INTEGRATION.md).

---

## Auth & Public API Reference

All JSON API endpoints return the `ApiResponse<T>` envelope:

- Success: `{ "success": true, "data": ... }`
- Error: `{ "success": false, "error": { "code": "...", "message": "..." } }`

Sensitive `/api/auth/*` and `/auth/*` endpoints enforce bucketed per-IP rate limiting via `AUTH_LIMITER` (isolated by `credentials`, `2fa`, `email`, `token`, and `oauth` buckets, with `Retry-After` on JSON `429` responses and `/login?error=too_many_requests` redirects on browser `/auth/*` routes). Read-only SPA bootstrap endpoints (`/api/auth/dashboard`, `/api/auth/context`, `/api/auth/2fa/setup`) and logout (`/api/auth/logout`, `/api/auth/logout-all`) are intentionally excluded from `AUTH_LIMITER`. State-changing `/api/auth/*` requests enforce `application/json` plus `Origin` / `Sec-Fetch-Site` CSRF validation.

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
| `/api/auth/2fa/enable`                  | `POST` | Confirm password/re-auth and TOTP code to enable 2FA                                   |
| `/api/auth/2fa/disable`                 | `POST` | Confirm password/re-auth and TOTP code to disable 2FA                                  |
| `/api/auth/2fa/verify`                  | `POST` | Complete 2FA challenge during sign-in using `HttpOnly` challenge cookie                |
| `/auth/github`, `/auth/github/callback` | `GET`  | GitHub OAuth flow                                                                      |
| `/auth/google`, `/auth/google/callback` | `GET`  | Google OAuth flow                                                                      |

---

## Security & Architecture

- **No JWTs:** Opaque session tokens stored in Cloudflare KV under the `session:` namespace with strict session ID format validation and bounded cookie parsing.
- **Scoped `HttpOnly` Cookies:** The `derbent_session` cookie uses `COOKIE_DOMAIN` for cross-subdomain SSO, while OAuth state cookies, registration verification nonce cookies, and pre-2FA challenge cookies use the `__Host-` prefix in production (never exposed to JavaScript or sibling subdomains).
- **Single Account & Anti-Enumeration:** Each email maps to a single global account across all connected apps; `/api/auth/register` keeps pending registrations out of `users` until verification, binds verification tokens to a same-browser `__Host-` nonce cookie (prompting for password setup on cross-device verification), and OAuth accounts bind to immutable provider subject IDs (`oauth_identities`) without silent email-only auto-linking into existing password accounts.
- **Hashed, Version-Bound Tokens & Atomic Cooldowns:** Email verification, password reset, magic-link, and 2FA challenge tokens are stored as SHA-256 digests in D1, bound to `token_version`, and paired with atomic single-statement `ON CONFLICT` D1 email cooldowns.
- **Separated Keys & HKDF At-Rest Encryption:** Admin API authentication (`DERBENT_ADMIN_API_KEY`) is isolated from data-at-rest encryption (`DERBENT_ENCRYPTION_KEY`), which derives domain-separated AES-256-GCM keys via Web Crypto HKDF-SHA256 and fails closed if missing.
- **Hijack & Eventually Consistent Revocation Protection:** Sessions verify `User-Agent` consistency, cached application login availability, and KV-backed `token_version` revocation state (`user_ver:<userId>`), trading KV's ~60s eventual consistency window to keep `verifySession` completely off D1 in steady state.
- **Static Asset Hardening:** `public/_headers` enforces strict `Content-Security-Policy` (no `'unsafe-inline'` in `script-src`), `Strict-Transport-Security`, and `X-Frame-Options: DENY`.
- **Scheduled Maintenance:** Daily cron (`0 0 * * *`) prunes `audit_logs` older than `AUDIT_LOG_RETENTION_DAYS` along with expired rows from `auth_tokens` and `auth_counters` in bounded batches.
