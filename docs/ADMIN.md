# Derbent Auth Engine - Admin API Reference

This document is the canonical reference for the Derbent Auth Engine Admin API (`/api/admin/*`), intended for AI assistants and engineers building the internal Admin Dashboard Worker.

## 1. Communication & Authentication

In production, `/api/admin/*` is **not exposed on the public internet** — any public HTTP request to `https://derbent.example.com/api/admin/*` returns `404 NOT_FOUND`. The Admin Dashboard Worker communicates with Derbent exclusively over a **Cloudflare Service Binding**.

### 1.1 Requirements

- **Authentication:** Every request **MUST** include `Authorization: Bearer <DERBENT_ADMIN_API_KEY>`. Note that `DERBENT_ADMIN_API_KEY` is dedicated exclusively to Admin API authentication; data-at-rest encryption uses `DERBENT_ENCRYPTION_KEY`.
- **Production Routing:** Invoke `c.env.DERBENT_SERVICE.adminFetch(req)` (WorkerEntrypoint RPC method, physically unreachable from public HTTP) or `c.env.DERBENT_SERVICE.fetch(req)` with `https://auth.internal/api/admin/...` (without public Cloudflare edge headers).
- **Local Development Routing:** When Derbent runs with `APP_ENV="development"`, `/api/admin/*` is also enabled on `http://localhost:7777/api/admin/*` so standalone local `cf dev` processes can communicate over localhost HTTP.
- **Caller Attribution:** Forward `x-admin-client-ip` and `x-admin-user-agent` from the incoming dashboard request so Derbent records the admin operator's IP address and User-Agent in `audit_logs` on authenticated requests (unauthenticated auth failures ignore forwarded `x-admin-*` headers so callers cannot spoof audit logs).

### 1.2 Example Fetch Wrapper (Dashboard Integration)

```typescript
import type { Context } from "hono";

export async function fetchDerbentAdmin<T>(c: Context, method: string, path: string, body?: unknown): Promise<T> {
  const isDev = c.env.APP_ENV === "development";
  const url = isDev ? `http://localhost:7777/api/admin${path}` : `https://auth.internal/api/admin${path}`;

  const req = new Request(url, {
    method,
    headers: {
      Authorization: `Bearer ${c.env.DERBENT_ADMIN_API_KEY}`,
      "Content-Type": "application/json",
      "x-admin-client-ip": c.req.header("cf-connecting-ip") ?? "unknown",
      "x-admin-user-agent": c.req.header("user-agent") ?? "unknown",
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const response = isDev ? await fetch(req) : await c.env.DERBENT_SERVICE.adminFetch(req);

  const envelope = (await response.json()) as
    | { readonly success: true; readonly data: T }
    | { readonly success: false; readonly error: { readonly code: string; readonly message: string } };

  if (!response.ok || !envelope.success) {
    const message = !envelope.success ? envelope.error.message : `Admin API Error: ${response.status}`;
    throw new Error(message);
  }

  return envelope.data;
}
```

### 1.3 Standard `ApiResponse<T>` Envelope

All `/api/admin/*` endpoints return the standard `ApiResponse<T>` JSON envelope:

```typescript
export type ApiResponse<T> =
  | {
      readonly success: true;
      readonly data: T;
    }
  | {
      readonly success: false;
      readonly error: {
        readonly code: string;
        readonly message: string;
      };
    };
```

### 1.4 Session Revocation & KV Eventual Consistency

Session state (`session:<uuid>`) and user token versions (`user_ver:<userId>`) are stored in **Cloudflare KV** so `verifySession` runs at the edge without querying D1 on every request. When an admin action revokes sessions (force password reset, disable 2FA, lock account, delete user, revoke sessions, or changing user metadata/verification status), Derbent updates D1 and writes the new `token_version` (or `-1` tombstone) to KV. Because KV is eventually consistent, revocations propagate globally across remote Cloudflare PoPs within up to ~60 seconds.

---

## 2. Data Models (`data` Payloads)

_Note: Because Derbent uses Cloudflare D1 (SQLite), database boolean flags are represented as `0` (`false`) and `1` (`true`)._

```typescript
export interface AdminStatsData {
  readonly users: {
    readonly total: number;
    readonly newLast7Days: number;
    readonly mfaEnabled: number;
    readonly mfaPercentage: number;
    readonly locked: number;
  };
  readonly activity: {
    readonly failedLogins24h: number;
    readonly lockouts24h: number;
    readonly pwdResets24h: number;
  };
  readonly trends: {
    readonly signups: readonly { readonly date: string; readonly count: number }[];
    readonly logins: readonly { readonly date: string; readonly success: number; readonly failed: number }[];
  };
}

export interface AdminAppView {
  readonly id: string; // Lowercase alphanumeric + dashes (e.g. 'web', 'docs')
  readonly name: string;
  readonly description: string | null;
  readonly icon: string | null; // Sanitized raw SVG string
  readonly prod_url: string;
  readonly dev_url: string;
  readonly allow_signups: 0 | 1;
  readonly allow_logins: 0 | 1;
  readonly show_on_dashboard: 0 | 1;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface AdminUserView {
  readonly id: string; // UUIDv7
  readonly email: string;
  readonly email_verified: 0 | 1;
  readonly token_version: number;
  readonly metadata: string; // JSON-serialized object
  readonly two_factor_enabled: 0 | 1;
  readonly is_locked: 0 | 1;
  readonly has_password: boolean; // false for OAuth-only accounts (phash is never returned)
  readonly created_at: string;
  readonly updated_at: string;
}

export interface AdminAuditLogView {
  readonly id: number;
  readonly user_id: string | null; // Nullable or '[DELETED_USER]' after user deletion
  readonly action: string; // e.g. 'login_success', 'admin_update_user', 'admin_auth_failed'
  readonly email: string | null;
  readonly ip: string | null;
  readonly user_agent: string | null;
  readonly details: string | null; // JSON-serialized object
  readonly created_at: string;
}

export interface PaginatedResult<T> {
  readonly items: readonly T[];
  readonly total: number;
  readonly page: number;
  readonly limit: number;
}
```

---

## 3. Endpoints

### 3.1 Get Dashboard Statistics

- **Route:** `GET /api/admin/stats`
- **Response `200 OK`:** `ApiResponse<AdminStatsData>`

---

### Settings Management

Manage dynamic runtime overrides stored in D1 (`settings`) and cached in KV (`derbent_config_cache`, encrypted via HKDF-AES-256-GCM using `DERBENT_ENCRYPTION_KEY`).

#### 3.2 Get All Settings

- **Route:** `GET /api/admin/settings`
- **Response `200 OK`:**

```json
{
  "success": true,
  "data": {
    "APP_NAME": {
      "value": "Derbent Custom",
      "source": "database",
      "is_secret": false
    },
    "LOG_LEVEL": {
      "value": "warn",
      "source": "env",
      "is_secret": false
    },
    "RESEND_API_KEY": {
      "value": "********",
      "source": "database",
      "is_secret": true
    }
  }
}
```

_Note: If an encrypted D1 secret row cannot be decrypted with the current `DERBENT_ENCRYPTION_KEY`, runtime invalidates `derbent_config_cache` in KV and falls back to static `env` (if configured). The entry includes `"decryption_error": true` (with `"source": "env"` if an env fallback is active, or `"value": "", "source": "database"` if none is set) so operators can re-save or clear it._

#### 3.3 Update Settings

- **Route:** `PATCH /api/admin/settings`
- **Body (JSON):** Partial map of editable setting keys (`LOG_LEVEL`, `APP_NAME`, `BASE_URL`, `COOKIE_DOMAIN`, `ALLOW_SIGNUPS`, `ALLOW_LOGINS`, `RESEND_DOMAIN`, `RESEND_API_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `PBKDF2_ITERATIONS`, `AUDIT_LOG_RETENTION_DAYS`; `APP_ENV` is deploy-time only and cannot be modified).
- **Behavior:**
  - `ALLOW_SIGNUPS` and `ALLOW_LOGINS` accept `"true"`, `"false"`, `""`, or `null` (clearing the override).
  - Requires `USE_DYNAMIC_CONFIG="true"` and `DERBENT_ENCRYPTION_KEY`.
  - Sending `"********"` for a secret key leaves the existing secret unchanged.
  - Sending `""` or `null` deletes the D1 override so Derbent falls back to static Worker bindings.
  - Applies all changes in a single `db.batch()` transaction and refreshes (or invalidates, if any secret fails decryption or KV write fails) the encrypted KV cache.
- **Response `200 OK`:** `ApiResponse<{ updated: true }>`

---

### Apps Management

Mutations to `apps` automatically invalidate `derbent_apps_cache` in KV and isolate memory.

#### 3.4 Get All Apps

- **Route:** `GET /api/admin/apps`
- **Response `200 OK`:** `ApiResponse<AdminAppView[]>`

#### 3.5 Get Single App

- **Route:** `GET /api/admin/apps/:id`
- **Response `200 OK`:** `ApiResponse<AdminAppView>`

#### 3.6 Create App

- **Route:** `POST /api/admin/apps`
- **Body (JSON):**
  - `id` (`string`, required, `/^[a-z0-9-]+$/`)
  - `name` (`string`, required)
  - `prod_url` (`string`, required, valid `https://` URL)
  - `dev_url` (`string`, required, valid `http://` or `https://` URL)
  - `allow_signups` (`0 | 1`, optional, defaults to `1`)
  - `allow_logins` (`0 | 1`, optional, defaults to `1`)
  - `show_on_dashboard` (`0 | 1`, optional, defaults to `1`; set to `0` to hide the app from `/`)
  - `description` (`string | null`, optional)
  - `icon` (`string | null`, optional, sanitized raw SVG max 16 KB)
- **Response `201 Created`:** `ApiResponse<{ id: string }>`

#### 3.7 Update App

- **Route:** `PATCH /api/admin/apps/:id`
- **Body (JSON):** Partial fields from Create App (excluding `id`).
- **Response `200 OK`:** `ApiResponse<AdminAppView>`

#### 3.8 Delete App

- **Route:** `DELETE /api/admin/apps/:id`
- **Response `200 OK`:** `ApiResponse<{ deleted: true }>`
- **Error `404`:** App not found.

---

### Users Management

#### 3.9 Get Users

- **Route:** `GET /api/admin/users`
- **Query Parameters:** `page` (default `1`), `limit` (default `20`, max `100`), `search` (optional exact `id` or partial `email`).
- **Response `200 OK`:** `ApiResponse<PaginatedResult<AdminUserView>>`

#### 3.10 Get Single User

- **Route:** `GET /api/admin/users/:id`
- **Response `200 OK`:** `ApiResponse<AdminUserView>`

#### 3.11 Update User

- **Route:** `PATCH /api/admin/users/:id`
- **Body (JSON):**
  - `metadata` (optional JSON object, max 8 KB serialized)
  - `email_verified` (optional `0 | 1`)
- **Behavior:** Changing `metadata` or un-verifying `email_verified` increments `token_version` and updates `user_ver:<userId>` in KV.
- **Response `200 OK`:** `ApiResponse<AdminUserView>`

#### 3.12 Force Reset Password

- **Route:** `POST /api/admin/users/:id/password`
- **Body (JSON):** `{ "newPassword": "..." }` (8–128 characters).
- **Behavior:** Updates `phash`, increments `token_version`, and updates `user_ver:<userId>` in KV (revoking existing sessions subject to KV eventual consistency). Rejects OAuth-only accounts with `400`.
- **Response `200 OK`:** `ApiResponse<{ reset: true }>`

#### 3.13 Disable 2FA

- **Route:** `DELETE /api/admin/users/:id/2fa`
- **Behavior:** Clears `two_factor_secret`, sets `two_factor_enabled = 0`, deletes any pending `2fa_setup:<userId>` token, increments `token_version`, and updates `user_ver:<userId>` in KV.
- **Response `200 OK`:** `ApiResponse<{ disabled: true }>`

#### 3.14 Delete User

- **Route:** `DELETE /api/admin/users/:id`
- **Behavior:** Atomically anonymizes historical `audit_logs` rows (`user_id = '[DELETED_USER]'`, clearing PII while preserving compliance history), deletes user-scoped rows in `auth_tokens` and `auth_counters`, deletes the `users` row, logs `admin_delete_user`, and writes a `-1` revocation tombstone to KV (`user_ver:<userId>`).
- **Response `200 OK`:** `ApiResponse<{ deleted: true }>`

#### 3.15 Revoke All Sessions

- **Route:** `DELETE /api/admin/users/:id/sessions`
- **Behavior:** Increments `token_version` in D1 and updates `user_ver:<userId>` in KV (propagates across edge PoPs within KV's ~60s eventual consistency window).
- **Response `200 OK`:** `ApiResponse<{ revoked: true }>`

#### 3.16 Lock / Unlock Account

- **Route:** `POST /api/admin/users/:id/lock`
- **Body (JSON):** `{ "locked": true | false }`
- **Behavior:** Locking sets `is_locked = 1`, increments `token_version` in the same SQL statement, and writes `-1` to `user_ver:<userId>` in KV. Unlocking sets `is_locked = 0` and restores the user's current `token_version` in KV.
- **Response `200 OK`:** `ApiResponse<{ locked: boolean }>`

---

### Audit Logs

#### 3.17 Get Global Audit Logs

- **Route:** `GET /api/admin/audit-logs`
- **Query Parameters:** `page` (default `1`), `limit` (default `50`, max `100`), `action` (optional filter).
- **Response `200 OK`:** `ApiResponse<PaginatedResult<AdminAuditLogView>>`

#### 3.18 Get User Audit Logs

- **Route:** `GET /api/admin/users/:id/audit-logs`
- **Query Parameters:** `page` (default `1`), `limit` (default `20`, max `100`).
- **Response `200 OK`:** `ApiResponse<PaginatedResult<AdminAuditLogView>>`
