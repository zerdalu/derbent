import { AdminCreateAppSchema, AdminUpdateAppSchema, AdminUpdateSettingsSchema } from "@shared/schemas/admin";
import {
  AuthContextDataSchema,
  DashboardDataSchema,
  MagicLinkPreviewDataSchema,
  VerifyEmailResultDataSchema,
} from "@shared/schemas/auth";
import { isSafeSvg } from "@shared/utils/svg";
import DerbentWorker, { adminApp, app } from "@worker/index";
import { clearDynamicConfigCache, resolveEffectiveConfig } from "@worker/middleware/config.middleware";
import { AppRepository, clearAppsCache } from "@worker/repositories/app.repository";
import { OAuthIdentityRepository } from "@worker/repositories/oauth-identity.repository";
import { SettingsRepository } from "@worker/repositories/settings.repository";
import { TokenRepository } from "@worker/repositories/token.repository";
import {
  REVOKED_USER_TOKEN_VERSION,
  UserTokenVersionRepository,
} from "@worker/repositories/user-token-version.repository";
import { UserRepository } from "@worker/repositories/user.repository";
import { EmailService } from "@worker/services/email.service";
import type {
  AppRecord,
  DerbentConfig,
  EmailQueueMessage,
  OAuthIdentityRecord,
  SettingRecord,
  UserRecord,
} from "@worker/types/models";
import {
  buildCookieOptions,
  buildHostCookieOptions,
  parseCookieHeaderAll,
  REG_VERIFY_NONCE_COOKIE_BASE,
  resolveHostCookieName,
  SESSION_COOKIE_NAME,
  TWO_FACTOR_CHALLENGE_COOKIE_BASE,
} from "@worker/utils/cookie";
import {
  decryptKV,
  decryptSecret,
  decryptTotpSecret,
  encryptKV,
  encryptSecret,
  encryptTotpSecret,
  hashPassword,
} from "@worker/utils/crypto";
import { normalizeRateLimitIp } from "@worker/utils/ip";
import { createRuntimeServices } from "@worker/utils/runtime";
import { generateHOTP } from "@worker/utils/totp";
import { sanitizeRedirect } from "@worker/utils/url";
import * as v from "valibot";
import { beforeEach, describe, expect, it } from "vitest";

const HealthResponseSchema = v.object({
  success: v.literal(true),
  data: v.object({
    status: v.string(),
    service: v.string(),
  }),
});

const ErrorResponseSchema = v.object({
  success: v.literal(false),
  error: v.object({
    code: v.string(),
    message: v.string(),
  }),
});

const LoginSuccessResponseSchema = v.object({
  success: v.literal(true),
  data: v.strictObject({
    status: v.literal("authenticated"),
    redirect: v.string(),
  }),
});

const LoginRequiresTwoFactorResponseSchema = v.object({
  success: v.literal(true),
  data: v.strictObject({
    status: v.literal("requires_2fa"),
    appId: v.nullable(v.string()),
    redirect: v.string(),
  }),
});

const RegisterResponseSchema = v.object({
  success: v.literal(true),
  data: v.object({
    redirect: v.string(),
  }),
});

const DashboardResponseSchema = v.object({
  success: v.literal(true),
  data: DashboardDataSchema,
});

const AuthContextResponseSchema = v.object({
  success: v.literal(true),
  data: AuthContextDataSchema,
});

const AdminAppsResponseSchema = v.object({
  success: v.literal(true),
  data: v.array(
    v.object({
      id: v.string(),
      name: v.string(),
      show_on_dashboard: v.union([v.literal(0), v.literal(1)]),
    }),
  ),
});

const SAMPLE_APP: AppRecord = {
  id: "acme",
  name: "Acme",
  description: "Example connected application",
  icon: null,
  prod_url: "https://acme.example.com",
  dev_url: "http://localhost:7101",
  allow_signups: 1,
  allow_logins: 1,
  show_on_dashboard: 1,
  created_at: "2026-01-01 00:00:00",
  updated_at: "2026-01-01 00:00:00",
};

const HIDDEN_APP: AppRecord = {
  id: "internal-admin",
  name: "Internal Admin",
  description: "Internal operations panel",
  icon: null,
  prod_url: "https://admin.example.com",
  dev_url: "http://localhost:7200",
  allow_signups: 0,
  allow_logins: 1,
  show_on_dashboard: 0,
  created_at: "2026-01-02 00:00:00",
  updated_at: "2026-01-02 00:00:00",
};

interface AuditEntry {
  readonly userId: string | null;
  readonly action: string;
  readonly email: string | null;
  readonly ip: string | null;
  readonly userAgent: string | null;
  readonly details: string | null;
}

interface MockDbOptions {
  readonly users?: readonly UserRecord[];
  readonly apps?: readonly AppRecord[];
  readonly oauthIdentities?: readonly OAuthIdentityRecord[];
  readonly settings?: readonly SettingRecord[];
  readonly auditLogsOut?: AuditEntry[];
  readonly onAppsSelect?: () => void;
  readonly onAuthCounterWrite?: () => void;
}

interface InternalMockStatement {
  readonly bind: (...args: unknown[]) => InternalMockStatement;
  readonly first: <T>() => Promise<T | null>;
  readonly all: <T>() => Promise<{
    readonly results: T[];
    readonly success: boolean;
    readonly meta: { readonly changes: number };
  }>;
  readonly run: () => Promise<{ readonly success: boolean; readonly meta: { readonly changes: number } }>;
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function createMockDb(options: MockDbOptions = {}): D1Database {
  const apps = new Map<string, AppRecord>((options.apps ?? [SAMPLE_APP]).map((entry) => [entry.id, entry]));
  const users = new Map<string, UserRecord>((options.users ?? []).map((entry) => [entry.id, entry]));
  const oauthIdentities = new Map<string, OAuthIdentityRecord>(
    (options.oauthIdentities ?? []).map((entry) => [`${entry.provider}:${entry.provider_user_id}`, entry]),
  );
  const settings = new Map<string, SettingRecord>((options.settings ?? []).map((entry) => [entry.key, entry]));
  const counters = new Map<string, { count: number; expiresAt: number }>();
  const tokens = new Map<string, { payload: string; attempts: number; expiresAt: number }>();

  const makeStatement = (sql: string, boundArgs: readonly unknown[] = []): InternalMockStatement => {
    const normalizedSql = sql.replace(/\s+/g, " ").trim();

    const executeFirst = async <T>(): Promise<T | null> => {
      if (normalizedSql.startsWith("SELECT * FROM apps WHERE id = ?")) {
        options.onAppsSelect?.();
        const id = asString(boundArgs[0]);
        return (apps.get(id) ?? null) as T | null;
      }

      if (normalizedSql.startsWith("SELECT count FROM auth_counters WHERE key = ? AND expires_at > ?")) {
        const key = asString(boundArgs[0]);
        const now = Number(boundArgs[1] ?? 0);
        const existing = counters.get(key);
        if (!existing || existing.expiresAt <= now) {
          return null;
        }
        return { count: existing.count } as T;
      }

      if (normalizedSql.startsWith("INSERT INTO auth_counters")) {
        options.onAuthCounterWrite?.();
        const key = asString(boundArgs[0]);
        const expiresAt = Number(boundArgs[1] ?? 0);
        const now = Number(boundArgs[2] ?? 0);
        const existing = counters.get(key);
        const nextCount = !existing || existing.expiresAt <= now ? 1 : existing.count + 1;
        const nextExpiresAt = !existing || existing.expiresAt <= now ? expiresAt : existing.expiresAt;
        counters.set(key, { count: nextCount, expiresAt: nextExpiresAt });
        return { count: nextCount } as T;
      }

      if (
        normalizedSql.startsWith("INSERT INTO auth_tokens") &&
        normalizedSql.includes("WHERE auth_tokens.expires_at <= ? RETURNING key")
      ) {
        const key = asString(boundArgs[0]);
        const expiresAt = Number(boundArgs[1] ?? 0);
        const now = Number(boundArgs[2] ?? 0);
        const existing = tokens.get(key);
        if (existing && existing.expiresAt > now) {
          return null;
        }
        tokens.set(key, { payload: "1", attempts: 0, expiresAt });
        return { key } as T;
      }

      if (normalizedSql.startsWith("SELECT payload, attempts FROM auth_tokens WHERE key = ? AND expires_at > ?")) {
        const key = asString(boundArgs[0]);
        const now = Number(boundArgs[1] ?? 0);
        const existing = tokens.get(key);
        if (!existing || existing.expiresAt <= now) {
          return null;
        }
        return { payload: existing.payload, attempts: existing.attempts } as T;
      }

      if (
        normalizedSql.startsWith("DELETE FROM auth_tokens WHERE key = ? AND expires_at > ? RETURNING payload, attempts")
      ) {
        const key = asString(boundArgs[0]);
        const now = Number(boundArgs[1] ?? 0);
        const existing = tokens.get(key);
        if (!existing || existing.expiresAt <= now) {
          return null;
        }
        tokens.delete(key);
        return { payload: existing.payload, attempts: existing.attempts } as T;
      }

      if (normalizedSql.startsWith("UPDATE auth_tokens SET attempts = attempts + 1 WHERE key = ? AND expires_at > ?")) {
        const key = asString(boundArgs[0]);
        const now = Number(boundArgs[1] ?? 0);
        const existing = tokens.get(key);
        if (!existing || existing.expiresAt <= now) {
          return null;
        }
        existing.attempts += 1;
        return { attempts: existing.attempts } as T;
      }

      if (normalizedSql.startsWith("SELECT * FROM oauth_identities WHERE provider = ? AND provider_user_id = ?")) {
        const provider = asString(boundArgs[0]);
        const providerUserId = asString(boundArgs[1]);
        return (oauthIdentities.get(`${provider}:${providerUserId}`) ?? null) as T | null;
      }

      if (normalizedSql.startsWith("SELECT * FROM oauth_identities WHERE user_id = ? AND provider = ?")) {
        const userId = asString(boundArgs[0]);
        const provider = asString(boundArgs[1]);
        const match = Array.from(oauthIdentities.values()).find(
          (entry) => entry.user_id === userId && entry.provider === provider,
        );
        return (match ?? null) as T | null;
      }

      if (normalizedSql.startsWith("SELECT * FROM users WHERE id = ?")) {
        const id = asString(boundArgs[0]);
        return (users.get(id) ?? null) as T | null;
      }

      if (normalizedSql.startsWith("SELECT * FROM users WHERE email = ?")) {
        const email = asString(boundArgs[0]);
        const match = Array.from(users.values()).find((entry) => entry.email === email);
        return (match ?? null) as T | null;
      }

      if (
        normalizedSql.startsWith(
          "UPDATE users SET phash = ?, token_version = token_version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        )
      ) {
        const phash = asString(boundArgs[0]);
        const id = asString(boundArgs[1]);
        const existing = users.get(id);
        if (!existing || (normalizedSql.includes("AND is_locked = 0") && existing.is_locked === 1)) {
          return null;
        }
        const updated: UserRecord = {
          ...existing,
          phash,
          token_version: existing.token_version + 1,
        };
        users.set(id, updated);
        return { token_version: updated.token_version } as T;
      }

      if (
        normalizedSql.startsWith(
          "UPDATE users SET phash = ?, email_verified = 1, token_version = token_version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        )
      ) {
        const phash = asString(boundArgs[0]);
        const id = asString(boundArgs[1]);
        const existing = users.get(id);
        if (!existing || (normalizedSql.includes("AND is_locked = 0") && existing.is_locked === 1)) {
          return null;
        }
        const updated: UserRecord = {
          ...existing,
          phash,
          email_verified: 1,
          token_version: existing.token_version + 1,
        };
        users.set(id, updated);
        return { token_version: updated.token_version } as T;
      }

      if (
        normalizedSql.startsWith(
          "UPDATE users SET token_version = token_version + 1 WHERE id = ? RETURNING token_version",
        )
      ) {
        const id = asString(boundArgs[0]);
        const existing = users.get(id);
        if (!existing) {
          return null;
        }
        const updated: UserRecord = {
          ...existing,
          token_version: existing.token_version + 1,
        };
        users.set(id, updated);
        return { token_version: updated.token_version } as T;
      }

      if (
        normalizedSql.startsWith(
          "UPDATE users SET is_locked = 1, token_version = token_version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? RETURNING token_version",
        )
      ) {
        const id = asString(boundArgs[0]);
        const existing = users.get(id);
        if (!existing) {
          return null;
        }
        const updated: UserRecord = {
          ...existing,
          is_locked: 1,
          token_version: existing.token_version + 1,
        };
        users.set(id, updated);
        return { token_version: updated.token_version } as T;
      }

      return null;
    };

    const executeAll = async <T>(): Promise<{
      readonly results: T[];
      readonly success: boolean;
      readonly meta: { readonly changes: number };
    }> => {
      if (normalizedSql.startsWith("SELECT * FROM apps")) {
        options.onAppsSelect?.();
        return { results: Array.from(apps.values()) as T[], success: true, meta: { changes: 0 } };
      }

      if (normalizedSql.startsWith("SELECT key, value, is_secret FROM settings")) {
        return { results: Array.from(settings.values()) as T[], success: true, meta: { changes: 0 } };
      }

      if (normalizedSql.startsWith("SELECT key, count FROM auth_counters WHERE key IN (?, ?) AND expires_at > ?")) {
        const key1 = asString(boundArgs[0]);
        const key2 = asString(boundArgs[1]);
        const now = Number(boundArgs[2] ?? 0);
        const rows: Array<{ key: string; count: number }> = [];
        for (const key of [key1, key2]) {
          const entry = counters.get(key);
          if (entry && entry.expiresAt > now) {
            rows.push({ key, count: entry.count });
          }
        }
        return { results: rows as T[], success: true, meta: { changes: 0 } };
      }

      if (normalizedSql.startsWith("INSERT INTO auth_counters")) {
        const row = await executeFirst<T>();
        return {
          results: row ? [row] : [],
          success: true,
          meta: { changes: row ? 1 : 0 },
        };
      }

      const runResult = await executeRun();
      return {
        results: [],
        success: runResult.success,
        meta: runResult.meta,
      };
    };

    const executeRun = async (): Promise<{
      readonly success: boolean;
      readonly meta: { readonly changes: number };
    }> => {
      if (normalizedSql.startsWith("INSERT INTO users")) {
        const id = asString(boundArgs[0]);
        const email = asString(boundArgs[1]);
        if (Array.from(users.values()).some((entry) => entry.email === email)) {
          throw new Error("UNIQUE constraint failed: users.email");
        }
        users.set(id, {
          id,
          email,
          phash: asString(boundArgs[2]),
          metadata: asString(boundArgs[3]),
          email_verified: boundArgs[4] === 1 ? 1 : 0,
          token_version: Number(boundArgs[5] ?? 1),
          two_factor_secret: typeof boundArgs[6] === "string" ? boundArgs[6] : null,
          two_factor_enabled: boundArgs[7] === 1 ? 1 : 0,
          is_locked: boundArgs[8] === 1 ? 1 : 0,
          created_at: "2026-01-01 00:00:00",
          updated_at: "2026-01-01 00:00:00",
        });
        return { success: true, meta: { changes: 1 } };
      }

      if (normalizedSql.startsWith("UPDATE users SET two_factor_secret = ?, two_factor_enabled = 1")) {
        const secret = asString(boundArgs[0]);
        const id = asString(boundArgs[1]);
        const existing = users.get(id);
        if (existing) {
          users.set(id, { ...existing, two_factor_secret: secret, two_factor_enabled: 1 });
          return { success: true, meta: { changes: 1 } };
        }
        return { success: true, meta: { changes: 0 } };
      }

      if (normalizedSql.startsWith("UPDATE users SET two_factor_secret = NULL, two_factor_enabled = 0")) {
        const id = asString(boundArgs[0]);
        const existing = users.get(id);
        if (existing) {
          users.set(id, { ...existing, two_factor_secret: null, two_factor_enabled: 0 });
          return { success: true, meta: { changes: 1 } };
        }
        return { success: true, meta: { changes: 0 } };
      }

      if (normalizedSql.startsWith("INSERT INTO oauth_identities")) {
        const provider = asString(boundArgs[0]);
        const providerUserId = asString(boundArgs[1]);
        const userId = asString(boundArgs[2]);
        const email = asString(boundArgs[3]);
        const mapKey = `${provider}:${providerUserId}`;
        if (oauthIdentities.has(mapKey)) {
          throw new Error("UNIQUE constraint failed: oauth_identities.provider, oauth_identities.provider_user_id");
        }
        oauthIdentities.set(mapKey, {
          provider,
          provider_user_id: providerUserId,
          user_id: userId,
          email,
          created_at: "2026-01-01 00:00:00",
          updated_at: "2026-01-01 00:00:00",
        });
        return { success: true, meta: { changes: 1 } };
      }

      if (normalizedSql.startsWith("UPDATE oauth_identities SET email = ?")) {
        const email = asString(boundArgs[0]);
        const provider = asString(boundArgs[1]);
        const providerUserId = asString(boundArgs[2]);
        const mapKey = `${provider}:${providerUserId}`;
        const existing = oauthIdentities.get(mapKey);
        if (existing) {
          oauthIdentities.set(mapKey, { ...existing, email });
          return { success: true, meta: { changes: 1 } };
        }
        return { success: true, meta: { changes: 0 } };
      }

      if (normalizedSql.startsWith("DELETE FROM oauth_identities WHERE user_id = ?")) {
        const userId = asString(boundArgs[0]);
        let changes = 0;
        for (const [mapKey, entry] of oauthIdentities.entries()) {
          if (entry.user_id === userId) {
            oauthIdentities.delete(mapKey);
            changes += 1;
          }
        }
        return { success: true, meta: { changes } };
      }

      if (normalizedSql.startsWith("DELETE FROM auth_counters WHERE key IN (?, ?)")) {
        options.onAuthCounterWrite?.();
        const key1 = asString(boundArgs[0]);
        const key2 = asString(boundArgs[1]);
        const deleted = Number(counters.delete(key1)) + Number(counters.delete(key2));
        return { success: true, meta: { changes: deleted } };
      }

      if (normalizedSql.startsWith("DELETE FROM auth_counters WHERE key = ?")) {
        options.onAuthCounterWrite?.();
        const key = asString(boundArgs[0]);
        return { success: true, meta: { changes: Number(counters.delete(key)) } };
      }

      if (normalizedSql.startsWith("INSERT INTO auth_tokens")) {
        const key = asString(boundArgs[0]);
        const payload = asString(boundArgs[1]);
        const attempts = Number(boundArgs[2] ?? 0);
        const expiresAt = Number(boundArgs[3] ?? 0);
        tokens.set(key, { payload, attempts, expiresAt });
        return { success: true, meta: { changes: 1 } };
      }

      if (normalizedSql.startsWith("DELETE FROM auth_tokens WHERE key = ?")) {
        const key = asString(boundArgs[0]);
        return { success: true, meta: { changes: Number(tokens.delete(key)) } };
      }

      if (normalizedSql.startsWith("INSERT INTO settings")) {
        const key = asString(boundArgs[0]);
        const value = typeof boundArgs[1] === "string" ? boundArgs[1] : null;
        const isSecret = boundArgs[2] === 1 ? 1 : 0;
        settings.set(key, { key, value, is_secret: isSecret });
        return { success: true, meta: { changes: 1 } };
      }

      if (normalizedSql.startsWith("DELETE FROM settings WHERE key = ?")) {
        const key = asString(boundArgs[0]);
        return { success: true, meta: { changes: Number(settings.delete(key)) } };
      }

      if (normalizedSql.startsWith("INSERT INTO audit_logs")) {
        options.auditLogsOut?.push({
          userId: typeof boundArgs[0] === "string" ? boundArgs[0] : null,
          action: asString(boundArgs[1]),
          email: typeof boundArgs[2] === "string" ? boundArgs[2] : null,
          ip: typeof boundArgs[3] === "string" ? boundArgs[3] : null,
          userAgent: typeof boundArgs[4] === "string" ? boundArgs[4] : null,
          details: typeof boundArgs[5] === "string" ? boundArgs[5] : null,
        });
        return { success: true, meta: { changes: 1 } };
      }

      return { success: true, meta: { changes: 0 } };
    };

    return {
      bind: (...args: unknown[]) => makeStatement(sql, args),
      first: executeFirst,
      all: executeAll,
      run: executeRun,
    };
  };

  return {
    prepare: (sql: string) => makeStatement(sql),
    batch: async <T>(statements: readonly D1PreparedStatement[]) => {
      const results = [];
      for (const stmt of statements) {
        const internal = stmt as unknown as InternalMockStatement;
        results.push(await internal.all<T>());
      }
      return results;
    },
  } as unknown as D1Database;
}

function createMockKv(): { readonly kv: KVNamespace; readonly store: Map<string, string> } {
  const store = new Map<string, string>();
  const kv = {
    get: async (key: string): Promise<string | null> => store.get(key) ?? null,
    put: async (key: string, value: string): Promise<void> => {
      store.set(key, value);
    },
    delete: async (key: string): Promise<void> => {
      store.delete(key);
    },
  } as unknown as KVNamespace;
  return { kv, store };
}

function createMockExecutionContext(): ExecutionContext {
  return {
    waitUntil: (): void => undefined,
    passThroughOnException: (): void => undefined,
    props: {},
  } as unknown as ExecutionContext;
}

function createTestEnv(overrides: Partial<CloudflareBindings> = {}): CloudflareBindings {
  const { kv } = createMockKv();
  return {
    ASSETS: {} as Fetcher,
    APP_ENV: "development",
    LOG_LEVEL: "warn",
    APP_NAME: "Derbent",
    BASE_URL: "http://localhost:7777",
    USE_DYNAMIC_CONFIG: "true",
    ALLOW_SIGNUPS: "true",
    ALLOW_LOGINS: "true",
    PBKDF2_ITERATIONS: "100000",
    AUDIT_LOG_RETENTION_DAYS: "30",
    COOKIE_DOMAIN: "localhost",
    RESEND_DOMAIN: "mail.example.com",
    RESEND_API_KEY: "",
    DERBENT_ADMIN_API_KEY: "test-master-key",
    DERBENT_ENCRYPTION_KEY: "test-encryption-key",
    GITHUB_CLIENT_ID: "",
    GITHUB_CLIENT_SECRET: "",
    GOOGLE_CLIENT_ID: "",
    GOOGLE_CLIENT_SECRET: "",
    DB: createMockDb(),
    KV: kv,
    EMAIL_QUEUE: {
      send: async (): Promise<void> => undefined,
    } as unknown as Queue,
    AUTH_RATE_LIMIT_PERIOD: "60",
    AUTH_LIMITER: {
      limit: async (): Promise<{ readonly success: boolean }> => ({ success: true }),
    } as unknown as RateLimit,
    ...overrides,
  };
}

beforeEach((): void => {
  clearDynamicConfigCache();
  clearAppsCache();
});

describe("worker API", () => {
  it("returns healthy status on GET /api/health", async (): Promise<void> => {
    const response = await app.request("/api/health", undefined, createTestEnv());
    expect(response.status).toBe(200);

    const raw: unknown = await response.json();
    const payload = v.parse(HealthResponseSchema, raw);

    expect(payload).toEqual({
      success: true,
      data: {
        status: "healthy",
        service: "Derbent",
      },
    });
  });

  it("returns JSON 404 for exact /api", async (): Promise<void> => {
    const response = await app.request("/api", undefined, createTestEnv());
    expect(response.status).toBe(404);

    const raw: unknown = await response.json();
    const payload = v.parse(ErrorResponseSchema, raw);

    expect(payload).toEqual({
      success: false,
      error: {
        code: "NOT_FOUND",
        message: "The requested edge endpoint was not found",
      },
    });
  });

  it("returns JSON 404 for unknown /api routes", async (): Promise<void> => {
    const response = await app.request("/api/does-not-exist", undefined, createTestEnv());
    expect(response.status).toBe(404);

    const raw: unknown = await response.json();
    const payload = v.parse(ErrorResponseSchema, raw);

    expect(payload).toEqual({
      success: false,
      error: {
        code: "NOT_FOUND",
        message: "The requested edge endpoint was not found",
      },
    });
  });

  it("hides /api/admin/* from public internet requests in production while allowing Service Binding access", async (): Promise<void> => {
    const auditLogs: AuditEntry[] = [];
    const { kv, store } = createMockKv();
    const prodEnv = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      DB: createMockDb({ auditLogsOut: auditLogs }),
      KV: kv,
    });
    const worker = new DerbentWorker(createMockExecutionContext(), prodEnv);

    // Public edge request carrying cf-connecting-ip / public hostname -> 404 NOT_FOUND
    const publicResponse = await worker.fetch(
      new Request("https://derbent.example.com/api/admin/apps", {
        headers: {
          Authorization: "Bearer test-master-key",
          "cf-connecting-ip": "203.0.113.10",
          "cf-ray": "test-ray-id",
        },
      }),
    );
    expect(publicResponse.status).toBe(404);

    // Service Binding RPC `adminFetch` with valid Bearer key -> 200 OK without touching admin_auth_blocked KV
    const rpcResponse = await worker.adminFetch(
      new Request("https://auth.internal/api/admin/apps", {
        headers: {
          Authorization: "Bearer test-master-key",
        },
      }),
    );
    expect(rpcResponse.status).toBe(200);
    const appsPayload = v.parse(AdminAppsResponseSchema, await rpcResponse.json());
    expect(appsPayload.data).toHaveLength(1);
    expect(appsPayload.data[0]?.id).toBe("acme");
    expect(Array.from(store.keys()).some((k) => k.startsWith("admin_auth_blocked:"))).toBe(false);

    // Invalid Bearer key via adminApp -> 401 and records admin_auth_failed audit log
    const badAuthResponse = await adminApp.request(
      "https://auth.internal/api/admin/apps",
      {
        headers: {
          Authorization: "Bearer wrong-key",
          "User-Agent": "AdminDashboardWorker/1.0",
        },
      },
      prodEnv,
    );
    expect(badAuthResponse.status).toBe(401);
    expect(auditLogs.some((entry) => entry.action === "admin_auth_failed")).toBe(true);
  });
});

describe("cookie options and crypto helpers", () => {
  it("omits Secure and Domain in development so localhost browsers persist session cookies", (): void => {
    const devConfig: DerbentConfig = {
      APP_ENV: "development",
      LOG_LEVEL: "debug",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      COOKIE_DOMAIN: "localhost",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "10000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    };

    const opts = buildCookieOptions(devConfig, 86400);
    expect(opts.secure).toBe(false);
    expect(opts.domain).toBeUndefined();
    expect(opts.httpOnly).toBe(true);
    expect(opts.sameSite).toBe("Lax");
    expect(opts.maxAge).toBe(86400);
  });

  it("sets Secure and Domain in production for session cookies while keeping OAuth state cookies host-only", (): void => {
    const prodConfig: DerbentConfig = {
      APP_ENV: "production",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    };

    const sessionOpts = buildCookieOptions(prodConfig, 86400);
    expect(sessionOpts.secure).toBe(true);
    expect(sessionOpts.domain).toBe(".example.com");

    const hostOpts = buildHostCookieOptions(prodConfig, 600);
    expect(hostOpts.secure).toBe(true);
    expect(hostOpts.domain).toBeUndefined();
  });

  it("caps parseCookieHeaderAll to prevent KV read amplification DoS", (): void => {
    const stuffedHeader = Array.from({ length: 25 }, (_, i) => `${SESSION_COOKIE_NAME}=fake-token-${i}`).join("; ");
    const parsed = parseCookieHeaderAll(stuffedHeader, SESSION_COOKIE_NAME);
    expect(parsed).toHaveLength(4);
  });

  it("round-trips HKDF v2 encrypted KV and TOTP secrets, supports key rotation, and fails closed on missing key", async (): Promise<void> => {
    const encrypted = await encryptKV(JSON.stringify({ APP_NAME: "Derbent" }), "old-key");
    const decryptedWithRotation = await decryptKV(encrypted, "new-key,old-key");
    expect(decryptedWithRotation).toBe(JSON.stringify({ APP_NAME: "Derbent" }));

    const totpEncrypted = await encryptTotpSecret("JBSWY3DPEHPK3PXP", "old-key");
    expect(totpEncrypted.startsWith("enc:v2:")).toBe(true);
    const totpDecrypted = await decryptTotpSecret(totpEncrypted, "new-key,old-key");
    expect(totpDecrypted).toBe("JBSWY3DPEHPK3PXP");

    await expect(encryptTotpSecret("JBSWY3DPEHPK3PXP", "")).rejects.toThrow(/DERBENT_ENCRYPTION_KEY/);
  });
});

describe("auth flows and KV caching", () => {
  it("authenticates password login using derbent_session cookie without writing redundant user_ver KV keys", async (): Promise<void> => {
    const phash = await hashPassword("correct-horse-battery", 100000);
    const user: UserRecord = {
      id: "user-1",
      email: "user@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const { kv, store } = createMockKv();
    const env = createTestEnv({
      DB: createMockDb({ users: [user] }),
      KV: kv,
    });

    const response = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "user@example.com",
          password: "correct-horse-battery",
          redirect: "/",
        }),
      },
      env,
    );

    expect(response.status).toBe(200);
    const payload = v.parse(LoginSuccessResponseSchema, await response.json());
    expect(payload.data).toEqual({
      status: "authenticated",
      redirect: "/",
    });

    const setCookieHeader = response.headers.get("set-cookie") ?? "";
    expect(setCookieHeader).toContain(`${SESSION_COOKIE_NAME}=`);
    expect(setCookieHeader).toContain("HttpOnly");
    expect(setCookieHeader).not.toContain("Secure");
    expect(setCookieHeader).not.toContain("Domain=");

    const storedSessionKeys = Array.from(store.keys()).filter((key) => key.startsWith("session:"));
    expect(storedSessionKeys).toHaveLength(1);
    const storedUserVerKeys = Array.from(store.keys()).filter((key) => key.startsWith("user_ver:"));
    expect(storedUserVerKeys).toHaveLength(0);

    // Verify RPC verifySession works with the issued derbent_session cookie across apps and omits appId
    const cookieMatch = setCookieHeader.match(/derbent_session=([^;]+)/);
    expect(cookieMatch?.[1]).toBeTruthy();
    const cookieHeader = `${SESSION_COOKIE_NAME}=${cookieMatch?.[1] ?? ""}`;
    const worker = new DerbentWorker(createMockExecutionContext(), env);

    const verified = await worker.verifySession(cookieHeader, "acme", "127.0.0.1", "Vitest-Agent");
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.session.userId).toBe("user-1");
      expect(verified.session.email).toBe("user@example.com");
      expect("appId" in verified.session).toBe(false);
    }

    const loggedOut = await worker.logoutSession(cookieHeader);
    expect(loggedOut).toEqual({ ok: true });

    const afterLogout = await worker.verifySession(cookieHeader, "acme", "127.0.0.1", "Vitest-Agent");
    expect(afterLogout.ok).toBe(false);
  });

  it("hides apps with show_on_dashboard=0 from GET /api/auth/dashboard while still allowing RPC verification", async (): Promise<void> => {
    const phash = await hashPassword("correct-horse-battery", 100000);
    const user: UserRecord = {
      id: "user-hidden",
      email: "admin@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const { kv } = createMockKv();
    const env = createTestEnv({
      DB: createMockDb({ users: [user], apps: [SAMPLE_APP, HIDDEN_APP] }),
      KV: kv,
    });

    const loginRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "admin@example.com",
          password: "correct-horse-battery",
          appId: "internal-admin",
          redirect: "http://localhost:7200/home",
        }),
      },
      env,
    );
    expect(loginRes.status).toBe(200);
    const loginData = v.parse(LoginSuccessResponseSchema, await loginRes.json());
    expect(loginData.data.redirect).toBe("http://localhost:7200/home");

    const cookieMatch = (loginRes.headers.get("set-cookie") ?? "").match(/derbent_session=([^;]+)/);
    const cookieHeader = `${SESSION_COOKIE_NAME}=${cookieMatch?.[1] ?? ""}`;

    const dashboardRes = await app.request(
      "http://localhost:7777/api/auth/dashboard",
      {
        headers: {
          Cookie: cookieHeader,
          "User-Agent": "Vitest-Agent",
        },
      },
      env,
    );
    expect(dashboardRes.status).toBe(200);
    const dashboardPayload = v.parse(DashboardResponseSchema, await dashboardRes.json());
    expect(dashboardPayload.data.session?.email).toBe("admin@example.com");
    expect(dashboardPayload.data.apps.map((entry) => entry.id)).toEqual(["acme"]);

    const worker = new DerbentWorker(createMockExecutionContext(), env);
    const verifyHidden = await worker.verifySession(cookieHeader, "internal-admin", "127.0.0.1", "Vitest-Agent");
    expect(verifyHidden.ok).toBe(true);
  });

  it("enforces global ALLOW_LOGINS and ALLOW_SIGNUPS flags across auth and RPC routes", async (): Promise<void> => {
    const phash = await hashPassword("correct-horse-battery", 100000);
    const user: UserRecord = {
      id: "user-disabled",
      email: "user@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const { kv } = createMockKv();
    const activeEnv = createTestEnv({
      DB: createMockDb({ users: [user] }),
      KV: kv,
    });

    const seedLoginRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "user@example.com",
          password: "correct-horse-battery",
          redirect: "/",
        }),
      },
      activeEnv,
    );
    expect(seedLoginRes.status).toBe(200);
    const cookieMatch = (seedLoginRes.headers.get("set-cookie") ?? "").match(/derbent_session=([^;]+)/);
    const cookieHeader = `${SESSION_COOKIE_NAME}=${cookieMatch?.[1] ?? ""}`;

    const disabledEnv = createTestEnv({
      ALLOW_LOGINS: "false",
      ALLOW_SIGNUPS: "false",
      DB: createMockDb({ users: [user] }),
      KV: kv,
    });

    const loginRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "user@example.com",
          password: "correct-horse-battery",
          appId: "acme",
          redirect: "/",
        }),
      },
      disabledEnv,
    );
    expect(loginRes.status).toBe(403);

    const registerRes = await app.request(
      "http://localhost:7777/api/auth/register",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "new@example.com",
          password: "ValidPassword123!",
          confirmPassword: "ValidPassword123!",
          appId: "acme",
          redirect: "/",
        }),
      },
      disabledEnv,
    );
    expect(registerRes.status).toBe(403);

    const worker = new DerbentWorker(createMockExecutionContext(), disabledEnv);
    const rpcVerify = await worker.verifySession(cookieHeader, "acme", "127.0.0.1", "Vitest-Agent");
    expect(rpcVerify.ok).toBe(false);
    if (!rpcVerify.ok) {
      expect(rpcVerify.status).toBe(403);
    }

    const dashboardRes = await app.request("http://localhost:7777/api/auth/dashboard", undefined, disabledEnv);
    expect(dashboardRes.status).toBe(200);
    const dashboardPayload = v.parse(DashboardResponseSchema, await dashboardRes.json());
    expect(dashboardPayload.data.allowLogins).toBe(false);
    expect(dashboardPayload.data.allowSignups).toBe(false);
    expect(dashboardPayload.data.apps[0]?.allowLogins).toBe(false);
    expect(dashboardPayload.data.apps[0]?.allowSignups).toBe(false);
  });

  it("normalizes same-origin BASE_URL redirects to relative paths, blocks /auth and /api on BASE_URL, and rejects untrusted origins", async (): Promise<void> => {
    const env = createTestEnv();

    const selfRes = await app.request(
      "http://localhost:7777/api/auth/context?redirect=http%3A%2F%2Flocalhost%3A7777%2F2fa%2Fsetup",
      undefined,
      env,
    );
    expect(selfRes.status).toBe(200);
    const selfPayload = v.parse(AuthContextResponseSchema, await selfRes.json());
    expect(selfPayload.data.appId).toBeNull();
    expect(selfPayload.data.redirect).toBe("/2fa/setup");

    const selfAuthRes = await app.request(
      "http://localhost:7777/api/auth/context?redirect=http%3A%2F%2Flocalhost%3A7777%2Fauth%2Fgithub",
      undefined,
      env,
    );
    expect(selfAuthRes.status).toBe(200);
    expect(v.parse(AuthContextResponseSchema, await selfAuthRes.json()).data.redirect).toBe("/");

    const selfApiRes = await app.request(
      "http://localhost:7777/api/auth/context?redirect=http%3A%2F%2Flocalhost%3A7777%2Fapi%2Fauth%2Fdashboard",
      undefined,
      env,
    );
    expect(selfApiRes.status).toBe(200);
    expect(v.parse(AuthContextResponseSchema, await selfApiRes.json()).data.redirect).toBe("/");

    const evilRes = await app.request(
      "http://localhost:7777/api/auth/context?redirect=https%3A%2F%2Fevil.example%2Fphish",
      undefined,
      env,
    );
    expect(evilRes.status).toBe(200);
    const evilPayload = v.parse(AuthContextResponseSchema, await evilRes.json());
    expect(evilPayload.data.redirect).toBe("/");
  });

  it("does not inject default flag values on partial AdminUpdateAppSchema payloads", (): void => {
    const parsed = v.parse(AdminUpdateAppSchema, { name: "Renamed App" });
    expect(parsed).toEqual({ name: "Renamed App" });
    expect(parsed.allow_signups).toBeUndefined();
    expect(parsed.allow_logins).toBeUndefined();
    expect(parsed.show_on_dashboard).toBeUndefined();
  });

  it("issues an HttpOnly two_factor_challenge cookie without exposing twoFactorToken in JSON on 2FA login", async (): Promise<void> => {
    const phash = await hashPassword("correct-horse-battery", 100000);
    const encryptedSecret = await encryptTotpSecret("JBSWY3DPEHPK3PXP", "test-encryption-key");
    const user: UserRecord = {
      id: "user-2fa",
      email: "mfa@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: encryptedSecret,
      two_factor_enabled: 1,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const env = createTestEnv({
      DB: createMockDb({ users: [user] }),
    });

    const response = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "mfa@example.com",
          password: "correct-horse-battery",
          appId: "acme",
          redirect: "/",
        }),
      },
      env,
    );

    expect(response.status).toBe(200);
    const payload = v.parse(LoginRequiresTwoFactorResponseSchema, await response.json());
    expect(payload.data).toEqual({
      status: "requires_2fa",
      appId: "acme",
      redirect: "/",
    });

    const setCookieHeader = response.headers.get("set-cookie") ?? "";
    expect(setCookieHeader).toContain("two_factor_challenge=");
    expect(setCookieHeader).toContain("HttpOnly");
  });

  it("returns a uniform 201 response on registration when a verified user already exists", async (): Promise<void> => {
    const auditLogs: AuditEntry[] = [];
    const existingUser: UserRecord = {
      id: "existing-user",
      email: "existing@example.com",
      email_verified: 1,
      phash: "existing-phash",
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const env = createTestEnv({
      DB: createMockDb({ users: [existingUser], auditLogsOut: auditLogs }),
    });

    const response = await app.request(
      "http://localhost:7777/api/auth/register",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "existing@example.com",
          password: "ValidPassword123!",
          confirmPassword: "ValidPassword123!",
          redirect: "/",
        }),
      },
      env,
    );

    expect(response.status).toBe(201);
    const payload = v.parse(RegisterResponseSchema, await response.json());
    expect(payload.data.redirect).toBe("/");
    expect(auditLogs.some((entry) => entry.action === "register_conflict_ignored")).toBe(true);
  });

  it("caches apps catalog in KV so repeated AppRepository lookups skip D1", async (): Promise<void> => {
    let d1SelectCount = 0;
    const { kv, store } = createMockKv();
    const db = createMockDb({
      onAppsSelect: () => {
        d1SelectCount += 1;
      },
    });
    const repo = new AppRepository(db, kv);

    const firstLookup = await repo.findById("acme");
    expect(firstLookup?.id).toBe("acme");
    expect(d1SelectCount).toBe(1);
    expect(store.has("derbent_apps_cache")).toBe(true);

    clearAppsCache();
    const secondLookup = await repo.findById("acme");
    expect(secondLookup?.id).toBe("acme");
    expect(d1SelectCount).toBe(1);
  });

  it("rejects OAuth initiation when client secret is missing", async (): Promise<void> => {
    const env = createTestEnv({
      GITHUB_CLIENT_ID: "gh-client-id",
      GITHUB_CLIENT_SECRET: "",
      GOOGLE_CLIENT_ID: "google-client-id",
      GOOGLE_CLIENT_SECRET: "",
    });

    const githubRes = await app.request("http://localhost:7777/auth/github", undefined, env);
    expect(githubRes.status).toBe(302);
    expect(githubRes.headers.get("location")).toContain("error=github_not_configured");

    const googleRes = await app.request("http://localhost:7777/auth/google", undefined, env);
    expect(googleRes.status).toBe(302);
    expect(googleRes.headers.get("location")).toContain("error=google_not_configured");
  });

  it("returns incremented token_version atomically from UserRepository.updatePassword", async (): Promise<void> => {
    const user: UserRecord = {
      id: "user-2",
      email: "reset@example.com",
      email_verified: 1,
      phash: "old-hash",
      token_version: 4,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const repo = new UserRepository(createMockDb({ users: [user] }));
    const nextVersion = await repo.updatePassword("user-2", "new-hash");
    expect(nextVersion).toBe(5);
  });
});

describe("security audit remediations", () => {
  it("prevents pre-account takeover by keeping pending signups out of users and binding verification to browser nonce", async (): Promise<void> => {
    const queuedEmails: EmailQueueMessage[] = [];
    const db = createMockDb();
    const env = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      DB: db,
      EMAIL_QUEUE: {
        send: async (msg: EmailQueueMessage): Promise<void> => {
          queuedEmails.push(msg);
        },
      } as unknown as Queue,
    });

    // Attacker pre-registers victim's email
    const regRes = await app.request(
      "https://derbent.example.com/api/auth/register",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Attacker-Browser",
        },
        body: JSON.stringify({
          email: "victim@example.com",
          password: "AttackerPassword123!",
          confirmPassword: "AttackerPassword123!",
          redirect: "/",
        }),
      },
      env,
    );

    expect(regRes.status).toBe(201);
    expect(regRes.headers.get("set-cookie")).toContain(`__Host-${REG_VERIFY_NONCE_COOKIE_BASE}=`);

    // No unverified user row was squatted in users
    const userRepo = new UserRepository(db);
    expect(await userRepo.findByEmail("victim@example.com")).toBeNull();
    expect(queuedEmails).toHaveLength(1);
    const verifyToken = queuedEmails[0]?.type === "verify_email" ? queuedEmails[0].token : "";
    expect(verifyToken).toBeTruthy();

    // Victim clicks link in their own browser (no attacker nonce cookie) -> must NOT activate attacker's password
    const crossBrowserVerifyRes = await app.request(
      "https://derbent.example.com/api/auth/verify-email",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Victim-Browser",
        },
        body: JSON.stringify({ token: verifyToken }),
      },
      env,
    );
    expect(crossBrowserVerifyRes.status).toBe(200);
    const promptPayload = v.parse(
      v.object({ success: v.literal(true), data: VerifyEmailResultDataSchema }),
      await crossBrowserVerifyRes.json(),
    );
    expect(promptPayload.data.status).toBe("password_required");
    expect(await userRepo.findByEmail("victim@example.com")).toBeNull();

    // Victim sets their own password to finish verification
    const completeVerifyRes = await app.request(
      "https://derbent.example.com/api/auth/verify-email",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Victim-Browser",
        },
        body: JSON.stringify({
          token: verifyToken,
          password: "VictimChosenPassword123!",
          confirmPassword: "VictimChosenPassword123!",
        }),
      },
      env,
    );
    expect(completeVerifyRes.status).toBe(200);
    const verifiedPayload = v.parse(
      v.object({ success: v.literal(true), data: VerifyEmailResultDataSchema }),
      await completeVerifyRes.json(),
    );
    expect(verifiedPayload.data.status).toBe("verified");

    // Attacker's pre-registered password is rejected; victim's password succeeds
    const attackerLoginRes = await app.request(
      "https://derbent.example.com/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Attacker-Browser",
        },
        body: JSON.stringify({
          email: "victim@example.com",
          password: "AttackerPassword123!",
          redirect: "/",
        }),
      },
      env,
    );
    expect(attackerLoginRes.status).toBe(401);

    const victimLoginRes = await app.request(
      "https://derbent.example.com/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Victim-Browser",
        },
        body: JSON.stringify({
          email: "victim@example.com",
          password: "VictimChosenPassword123!",
          redirect: "/",
        }),
      },
      env,
    );
    expect(victimLoginRes.status).toBe(200);
  });

  it("completes email verification in one click when the matching browser nonce cookie is present", async (): Promise<void> => {
    const queuedEmails: EmailQueueMessage[] = [];
    const env = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      EMAIL_QUEUE: {
        send: async (msg: EmailQueueMessage): Promise<void> => {
          queuedEmails.push(msg);
        },
      } as unknown as Queue,
    });

    const regRes = await app.request(
      "https://derbent.example.com/api/auth/register",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Same-Browser",
        },
        body: JSON.stringify({
          email: "same@example.com",
          password: "SameBrowserPassword123!",
          confirmPassword: "SameBrowserPassword123!",
          redirect: "/",
        }),
      },
      env,
    );
    const setCookie = regRes.headers.get("set-cookie") ?? "";
    const nonceMatch = setCookie.match(/__Host-reg_verify_nonce=([^;]+)/);
    const verifyToken = queuedEmails[0]?.type === "verify_email" ? queuedEmails[0].token : "";
    expect(nonceMatch?.[1]).toBeTruthy();

    const verifyRes = await app.request(
      "https://derbent.example.com/api/auth/verify-email",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Same-Browser",
          Cookie: `__Host-reg_verify_nonce=${nonceMatch?.[1] ?? ""}`,
        },
        body: JSON.stringify({ token: verifyToken }),
      },
      env,
    );
    expect(verifyRes.status).toBe(200);
    const payload = v.parse(
      v.object({ success: v.literal(true), data: VerifyEmailResultDataSchema }),
      await verifyRes.json(),
    );
    expect(payload.data.status).toBe("verified");
  });

  it("normalizes IPv6 /64 subnets for rate limiting and enforces hard per-email lockout across rotating IPs", async (): Promise<void> => {
    expect(normalizeRateLimitIp("2001:db8:abcd:1::1")).toBe("2001:0db8:abcd:0001::/64");
    expect(normalizeRateLimitIp("2001:0DB8:ABCD:0001:ffff:1234:5678:9abc")).toBe("2001:0db8:abcd:0001::/64");
    expect(normalizeRateLimitIp("::ffff:203.0.113.42")).toBe("203.0.113.42");

    const seenLimiterKeys: string[] = [];
    let authCounterWrites = 0;
    const phash = await hashPassword("real-password-123", 100000);
    const user: UserRecord = {
      id: "user-bruteforce",
      email: "target@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const env = createTestEnv({
      DB: createMockDb({
        users: [user],
        onAuthCounterWrite: () => {
          authCounterWrites += 1;
        },
      }),
      AUTH_LIMITER: {
        limit: async ({ key }: { readonly key: string }): Promise<{ readonly success: boolean }> => {
          seenLimiterKeys.push(key);
          return { success: true };
        },
      } as unknown as RateLimit,
    });

    // Clean valid login performs 0 D1 writes to auth_counters
    const cleanLoginRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Legit-Agent",
          "cf-connecting-ip": "203.0.113.1",
        },
        body: JSON.stringify({
          email: "target@example.com",
          password: "real-password-123",
          redirect: "/",
        }),
      },
      env,
    );
    expect(cleanLoginRes.status).toBe(200);
    expect(authCounterWrites).toBe(0);
    seenLimiterKeys.length = 0;

    // Two rotating IPv6 addresses in the same /64 produce the same bucket-prefixed rate-limit key
    await app.request(
      "http://localhost:7777/auth/github",
      { headers: { "cf-connecting-ip": "2001:db8:1:2::10" } },
      env,
    );
    await app.request(
      "http://localhost:7777/auth/github",
      { headers: { "cf-connecting-ip": "2001:db8:1:2::9999" } },
      env,
    );
    expect(seenLimiterKeys).toEqual(["oauth:2001:0db8:0001:0002::/64", "oauth:2001:0db8:0001:0002::/64"]);

    // 10 failed login attempts from distinct IPv4 addresses, then a valid login from a clean IP
    // must NOT reset the global per-email failure counter
    for (let i = 1; i <= 10; i++) {
      const res = await app.request(
        "http://localhost:7777/api/auth/login",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: "http://localhost:7777",
            "Sec-Fetch-Site": "same-origin",
            "User-Agent": "Bot-Agent",
            "cf-connecting-ip": `198.51.100.${i}`,
          },
          body: JSON.stringify({
            email: "target@example.com",
            password: "wrong-password-123",
            redirect: "/",
          }),
        },
        env,
      );
      expect(res.status).toBe(401);
    }

    const midLegitRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Legit-Agent",
          "cf-connecting-ip": "203.0.113.2",
        },
        body: JSON.stringify({
          email: "target@example.com",
          password: "real-password-123",
          redirect: "/",
        }),
      },
      env,
    );
    expect(midLegitRes.status).toBe(200);

    // 20 more failed attempts from distinct IPs reach 30 total and trip the per-email lockout on attempt 31
    for (let i = 11; i <= 30; i++) {
      const res = await app.request(
        "http://localhost:7777/api/auth/login",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: "http://localhost:7777",
            "Sec-Fetch-Site": "same-origin",
            "User-Agent": "Bot-Agent",
            "cf-connecting-ip": `198.51.100.${i}`,
          },
          body: JSON.stringify({
            email: "target@example.com",
            password: "wrong-password-123",
            redirect: "/",
          }),
        },
        env,
      );
      expect(res.status).toBe(401);
    }

    // 31st attempt from a brand-new IP MUST be rejected with 429 (no free guess per new IP)
    const thirtyFirstRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Bot-Agent",
          "cf-connecting-ip": "203.0.113.200",
        },
        body: JSON.stringify({
          email: "target@example.com",
          password: "real-password-123",
          redirect: "/",
        }),
      },
      env,
    );
    expect(thirtyFirstRes.status).toBe(429);
  });

  it("prefixes host-only cookies with __Host- in production, stores OAuth state server-side, and sends Cache-Control: no-store", async (): Promise<void> => {
    const prodConfig: DerbentConfig = {
      APP_ENV: "production",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    };
    expect(resolveHostCookieName(TWO_FACTOR_CHALLENGE_COOKIE_BASE, prodConfig)).toBe("__Host-two_factor_challenge");

    const env = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      GITHUB_CLIENT_ID: "gh-id",
      GITHUB_CLIENT_SECRET: "gh-secret",
    });

    const healthRes = await app.request("https://derbent.example.com/api/health", undefined, env);
    expect(healthRes.headers.get("cache-control")).toBe("no-store");

    const notFoundRes = await app.request("https://derbent.example.com/api/missing", undefined, env);
    expect(notFoundRes.headers.get("cache-control")).toBe("no-store");

    const oauthRes = await app.request("https://derbent.example.com/auth/github", undefined, env);
    expect(oauthRes.status).toBe(302);
    expect(oauthRes.headers.get("cache-control")).toBe("no-store");

    const setCookie = oauthRes.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("__Host-github_oauth_state=");
    expect(setCookie).toContain("Secure");
    expect(setCookie).not.toContain("Domain=");

    // Cookie value is an opaque UUID token (not plaintext JSON/PKCE verifier)
    const tokenMatch = setCookie.match(/__Host-github_oauth_state=([^;]+)/);
    expect(tokenMatch?.[1]).toMatch(/^[0-9a-f-]{36}$/i);
  });

  it("verifies DERBENT_ADMIN_API_KEY before failure counters, ignores spoofed x-admin-* headers before auth, and throttles only invalid attempts", async (): Promise<void> => {
    const auditLogs: AuditEntry[] = [];
    const env = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      DB: createMockDb({ auditLogsOut: auditLogs }),
    });

    // 5 failed attempts with spoofed x-admin-* headers are bucketed by transport source ("service-binding")
    // and never record the untrusted x-admin-* headers in audit_logs.
    for (let i = 0; i < 6; i++) {
      const res = await adminApp.request(
        "https://auth.internal/api/admin/apps",
        {
          headers: {
            Authorization: "Bearer wrong-key",
            "User-Agent": "Probe-Agent/1.0",
            "x-admin-client-ip": `198.51.100.${i + 10}`,
            "x-admin-user-agent": "Spoofed-Admin-UA",
          },
        },
        env,
      );
      expect(res.status).toBe(i >= 4 ? 429 : 401);
      if (i >= 4) {
        expect(res.headers.get("retry-after")).toBe("300");
      }
    }

    // Audit log writes are capped at MAX_ADMIN_AUTH_IP_FAILURES (5) and never reflect spoofed headers
    const bindingFailures = auditLogs.filter((entry) => entry.action === "admin_auth_failed");
    expect(bindingFailures).toHaveLength(5);
    for (const entry of bindingFailures) {
      expect(entry.ip).toBe("service-binding");
      expect(entry.userAgent).toBe("Probe-Agent/1.0");
    }

    // Even after hitting the IP failure cap, a legitimate caller with the valid Bearer key still succeeds (no self-DoS)
    const validAfterIpCap = await adminApp.request(
      "https://auth.internal/api/admin/apps",
      {
        headers: {
          Authorization: "Bearer test-master-key",
        },
      },
      env,
    );
    expect(validAfterIpCap.status).toBe(200);

    // 14 more failures from distinct cf-connecting-ip addresses hit the global cap (6 + 14 = 20 total)
    // and record cf-connecting-ip rather than any spoofed x-admin-client-ip
    for (let i = 0; i < 14; i++) {
      const res = await adminApp.request(
        "https://auth.internal/api/admin/apps",
        {
          headers: {
            Authorization: "Bearer wrong-key",
            "cf-connecting-ip": `198.51.101.${i + 1}`,
            "x-admin-client-ip": "203.0.113.250",
          },
        },
        env,
      );
      expect(res.status).toBe(i === 13 ? 429 : 401);
      if (i === 13) {
        expect(res.headers.get("retry-after")).toBe("300");
      }
    }
    expect(auditLogs.some((entry) => entry.ip === "203.0.113.250")).toBe(false);
    expect(auditLogs.some((entry) => entry.ip === "198.51.101.1")).toBe(true);

    // Valid Bearer key MUST still succeed even when global invalid-attempt throttling is active
    const validAfterGlobalCap = await adminApp.request(
      "https://auth.internal/api/admin/apps",
      {
        headers: {
          Authorization: "Bearer test-master-key",
          "cf-connecting-ip": "203.0.113.99",
        },
      },
      env,
    );
    expect(validAfterGlobalCap.status).toBe(200);
  });

  it("enforces is_locked and brute-force lockout on changePassword and preserves locked KV tombstones", async (): Promise<void> => {
    const phash = await hashPassword("ValidCurrentPass123!", 100000);
    const lockedUser: UserRecord = {
      id: "user-locked",
      email: "locked@example.com",
      email_verified: 1,
      phash,
      token_version: 2,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 1,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const { kv } = createMockKv();
    const db = createMockDb({ users: [lockedUser] });
    const env = createTestEnv({ DB: db, KV: kv });
    const services = createRuntimeServices(env, {
      APP_ENV: "development",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });

    await services.userTokenVersionRepo.markUserRevoked(lockedUser.id);

    // Locked user cannot change password
    await expect(
      services.authService.changePassword(
        lockedUser.id,
        "ValidCurrentPass123!",
        "BrandNewPassword123!",
        "127.0.0.1",
        "Vitest-Agent",
      ),
    ).rejects.toThrow(/locked/i);

    // Admin revoking sessions on an already-locked user keeps the -1 KV tombstone intact
    await services.adminService.revokeAllSessions(lockedUser.id);
    const versionRepo = new UserTokenVersionRepository(kv);
    expect(await versionRepo.getUserVersion(lockedUser.id)).toBe(REVOKED_USER_TOKEN_VERSION);

    // Unlocked user gets locked out and has token_version incremented after 5 wrong currentPassword attempts
    const activeUser: UserRecord = { ...lockedUser, id: "user-active", email: "active@example.com", is_locked: 0 };
    const db2 = createMockDb({ users: [activeUser] });
    const { kv: kv2 } = createMockKv();
    const env2 = createTestEnv({ DB: db2, KV: kv2 });
    const services2 = createRuntimeServices(env2, {
      APP_ENV: "development",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });

    for (let i = 0; i < 4; i++) {
      await expect(
        services2.authService.changePassword(
          activeUser.id,
          "WrongPassword!",
          "NewPassword123!",
          "127.0.0.1",
          "Vitest-Agent",
        ),
      ).rejects.toThrow(/incorrect current password/i);
    }

    await expect(
      services2.authService.changePassword(
        activeUser.id,
        "WrongPassword!",
        "NewPassword123!",
        "127.0.0.1",
        "Vitest-Agent",
      ),
    ).rejects.toThrow(/too many failed password attempts/i);

    expect(await new UserTokenVersionRepository(kv2).getUserVersion(activeUser.id)).toBe(3);
  });

  it("blocks silent email-only OAuth auto-linking and binds OAuth accounts by provider subject ID", async (): Promise<void> => {
    const phash = await hashPassword("StrongPassword123!", 100000);
    const passwordUser: UserRecord = {
      id: "user-pwd",
      email: "alice@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const auditLogs: AuditEntry[] = [];
    const db = createMockDb({ users: [passwordUser], auditLogsOut: auditLogs });
    const env = createTestEnv({ DB: db });
    const services = createRuntimeServices(env, {
      APP_ENV: "development",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });

    // Unauthenticated OAuth login must NOT silently take over the existing password account
    await expect(
      services.authService.loginWithOAuth("alice@example.com", "google", "google-sub-123", null, "127.0.0.1", "Agent"),
    ).rejects.toThrow(/already exists/i);
    expect(auditLogs.some((entry) => entry.action === "oauth_auto_link_blocked")).toBe(true);

    // Explicit authenticated linking binds (google, google-sub-123) to user-pwd
    const linked = await services.authService.loginWithOAuth(
      "alice@example.com",
      "google",
      "google-sub-123",
      null,
      "127.0.0.1",
      "Agent",
      passwordUser.id,
    );
    expect(linked.requires2FA).toBe(false);

    const identityRepo = new OAuthIdentityRepository(db);
    const storedIdentity = await identityRepo.findByProviderUser("google", "google-sub-123");
    expect(storedIdentity?.user_id).toBe(passwordUser.id);

    // Subsequent OAuth login resolves via immutable provider subject ID even if provider email changes
    const repeatLogin = await services.authService.loginWithOAuth(
      "alice-new-email@example.com",
      "google",
      "google-sub-123",
      null,
      "127.0.0.1",
      "Agent",
    );
    expect(repeatLogin.requires2FA).toBe(false);
  });

  it("requires password re-authentication and rotates session ID when enabling 2FA", async (): Promise<void> => {
    const phash = await hashPassword("EnableTwoFactorPass123!", 100000);
    const user: UserRecord = {
      id: "user-enable-2fa",
      email: "enable2fa@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const { kv, store } = createMockKv();
    const db = createMockDb({ users: [user] });
    const env = createTestEnv({ DB: db, KV: kv });

    const loginRes = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({
          email: "enable2fa@example.com",
          password: "EnableTwoFactorPass123!",
          redirect: "/",
        }),
      },
      env,
    );
    const oldSessionId = (loginRes.headers.get("set-cookie") ?? "").match(/derbent_session=([^;]+)/)?.[1] ?? "";
    expect(oldSessionId).toBeTruthy();

    const setupRes = await app.request(
      "http://localhost:7777/api/auth/2fa/setup",
      {
        headers: {
          Cookie: `${SESSION_COOKIE_NAME}=${oldSessionId}`,
          "User-Agent": "Vitest-Agent",
        },
      },
      env,
    );
    expect(setupRes.status).toBe(200);
    expect(setupRes.headers.get("cache-control")).toBe("no-store");
    const setupBody = v.parse(
      v.object({
        success: v.literal(true),
        data: v.object({ enabled: v.literal(false), secret: v.string(), hasPassword: v.boolean() }),
      }),
      await setupRes.json(),
    );
    expect(setupBody.data.hasPassword).toBe(true);

    const validCode = await generateHOTP(setupBody.data.secret, Math.floor(Date.now() / 30000));

    // Omitting currentPassword is rejected
    const missingPwdRes = await app.request(
      "http://localhost:7777/api/auth/2fa/enable",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
          Cookie: `${SESSION_COOKIE_NAME}=${oldSessionId}`,
        },
        body: JSON.stringify({ code: validCode }),
      },
      env,
    );
    expect(missingPwdRes.status).toBe(400);

    // Providing correct currentPassword + valid code enables 2FA and rotates session ID
    const enableRes = await app.request(
      "http://localhost:7777/api/auth/2fa/enable",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
          Cookie: `${SESSION_COOKIE_NAME}=${oldSessionId}`,
        },
        body: JSON.stringify({ code: validCode, currentPassword: "EnableTwoFactorPass123!" }),
      },
      env,
    );
    expect(enableRes.status).toBe(200);
    const rotatedSessionId = (enableRes.headers.get("set-cookie") ?? "").match(/derbent_session=([^;]+)/)?.[1] ?? "";
    expect(rotatedSessionId).toBeTruthy();
    expect(rotatedSessionId).not.toBe(oldSessionId);
    expect(store.has(`session:${oldSessionId}`)).toBe(false);
    expect(store.has(`session:${rotatedSessionId}`)).toBe(true);
  });

  it("delivers one-time tokens in URL fragments (#token=) and supports non-consuming magic link preview", async (): Promise<void> => {
    const loggedUrls: string[] = [];
    const emailService = new EmailService(
      true,
      "Derbent",
      "https://derbent.example.com",
      "",
      "mail.example.com",
      undefined,
      {
        debug: (): void => undefined,
        info: (msg: string): void => {
          loggedUrls.push(msg);
        },
        warn: (): void => undefined,
        error: (): void => undefined,
      } as unknown as import("@worker/utils/logger").Logger,
    );

    await emailService.sendVerificationEmail("u@example.com", "verify-tok-1", "acme", "https://acme.example.com");
    await emailService.sendPasswordResetEmail("u@example.com", "reset-tok-1");
    await emailService.sendMagicLinkEmail("u@example.com", "magic-tok-1", "https://acme.example.com", "acme");

    expect(loggedUrls[0]).toContain("#token=verify-tok-1");
    expect(loggedUrls[0]).not.toContain("?token=");
    expect(loggedUrls[1]).toContain("/reset-password#token=reset-tok-1");
    expect(loggedUrls[2]).toContain("#token=magic-tok-1");
    expect(loggedUrls[2]).not.toContain("token=magic-tok-1&");

    const user: UserRecord = {
      id: "user-magic",
      email: "alice@example.com",
      email_verified: 1,
      phash: "OAUTH:GITHUB",
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };
    const db = createMockDb({ users: [user] });
    const env = createTestEnv({ DB: db });
    const tokenRepo = new TokenRepository(db, env.DERBENT_ENCRYPTION_KEY);
    await tokenRepo.saveMagicLinkToken("magic-preview-token", user.id, user.token_version);

    const previewRes = await app.request(
      "http://localhost:7777/api/auth/magic-link/preview",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: JSON.stringify({ token: "magic-preview-token" }),
      },
      env,
    );
    expect(previewRes.status).toBe(200);
    const previewBody = v.parse(
      v.object({ success: v.literal(true), data: MagicLinkPreviewDataSchema }),
      await previewRes.json(),
    );
    expect(previewBody.data.maskedEmail).toBe("a***e@example.com");

    // Token was NOT consumed by preview
    expect(await tokenRepo.getMagicLinkTokenData("magic-preview-token")).not.toBeNull();
  });

  it("applies URL, SVG, AAD crypto, schema, and User-Agent hardening controls", async (): Promise<void> => {
    // Redirect URL hardening
    expect(sanitizeRedirect("https://user:pass@acme.example.com/", ["https://acme.example.com"])).toBe("/");
    expect(sanitizeRedirect("https:acme.example.com", ["https://acme.example.com"])).toBe("/");
    expect(sanitizeRedirect("HTTPS://ACME.EXAMPLE.COM/path", ["https://acme.example.com"])).toBe(
      "https://acme.example.com/path",
    );

    // SVG CSS backslash escape blocked
    expect(
      isSafeSvg(
        '<svg xmlns="http://www.w3.org/2000/svg"><path fill="\\75 rl(https://evil.example/x)" d="M0 0"/></svg>',
      ),
    ).toBe(false);

    // AES-GCM v3 AAD binding prevents cross-row ciphertext swap and fails closed on plaintext
    const encTotp = await encryptTotpSecret("JBSWY3DPEHPK3PXP", "secret-key", "user-a");
    expect(encTotp.startsWith("enc:v3:")).toBe(true);
    expect(await decryptTotpSecret(encTotp, "secret-key", "user-a")).toBe("JBSWY3DPEHPK3PXP");
    await expect(decryptTotpSecret(encTotp, "secret-key", "user-b")).rejects.toThrow();
    await expect(decryptTotpSecret("PLAINTEXTSECRET", "secret-key", "user-a")).rejects.toThrow(/unencrypted/i);

    const encSetting = await encryptSecret("api-secret", "secret-key", "RESEND_API_KEY");
    expect(encSetting.startsWith("enc:v3:")).toBe(true);
    expect(await decryptSecret(encSetting, "secret-key", "RESEND_API_KEY")).toBe("api-secret");
    await expect(decryptSecret(encSetting, "secret-key", "GITHUB_CLIENT_SECRET")).rejects.toThrow();
    await expect(decryptSecret("plaintext-secret", "secret-key", "RESEND_API_KEY")).rejects.toThrow(/unencrypted/i);

    // Admin schemas enforce https:// on prod_url and 100000 PBKDF2 iterations
    expect(
      v.safeParse(AdminCreateAppSchema, {
        id: "demo",
        name: "Demo",
        prod_url: "http://demo.example.com",
        dev_url: "http://localhost:3000",
      }).success,
    ).toBe(false);
    expect(v.safeParse(AdminUpdateSettingsSchema, { PBKDF2_ITERATIONS: "10000" }).success).toBe(false);
    expect(v.safeParse(AdminUpdateSettingsSchema, { PBKDF2_ITERATIONS: "100000" }).success).toBe(true);
  });

  it("treats whitespace-only optional secrets as unset so bootstrap placeholders do not enable OAuth providers", async (): Promise<void> => {
    const env = createTestEnv({
      RESEND_API_KEY: " ",
      GITHUB_CLIENT_ID: " ",
      GITHUB_CLIENT_SECRET: " ",
      GOOGLE_CLIENT_ID: " ",
      GOOGLE_CLIENT_SECRET: " ",
    });

    const contextRes = await app.request("http://localhost:7777/api/auth/context", undefined, env);
    expect(contextRes.status).toBe(200);
    const body = v.parse(
      v.object({
        success: v.literal(true),
        data: v.object({
          providers: v.object({
            github: v.boolean(),
            google: v.boolean(),
          }),
        }),
      }),
      await contextRes.json(),
    );
    expect(body.data.providers).toEqual({ github: false, google: false });
  });

  it("blocks GET-based OAuth linking, prevents pre-2FA linking, and blocks relative /auth and /api redirects", async (): Promise<void> => {
    const phash = await hashPassword("StrongPassword123!", 100000);
    const encryptedSecret = await encryptTotpSecret("JBSWY3DPEHPK3PXP", "test-encryption-key", "user-2fa-link");
    const mfaUser: UserRecord = {
      id: "user-2fa-link",
      email: "mfa-link@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: encryptedSecret,
      two_factor_enabled: 1,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const db = createMockDb({ users: [mfaUser] });
    const env = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      GITHUB_CLIENT_ID: "gh-id",
      GITHUB_CLIENT_SECRET: "gh-secret",
      GOOGLE_CLIENT_ID: "google-id",
      GOOGLE_CLIENT_SECRET: "google-secret",
      DB: db,
    });

    // GET /auth/{github,google}?intent=link must be rejected without setting an OAuth state cookie
    const ghLinkRes = await app.request("https://derbent.example.com/auth/github?intent=link", undefined, env);
    expect(ghLinkRes.status).toBe(302);
    expect(ghLinkRes.headers.get("location")).toContain("error=github_failed");
    expect(ghLinkRes.headers.get("set-cookie")).toBeNull();

    const googleLinkRes = await app.request("https://derbent.example.com/auth/google?intent=link", undefined, env);
    expect(googleLinkRes.status).toBe(302);
    expect(googleLinkRes.headers.get("location")).toContain("error=google_failed");
    expect(googleLinkRes.headers.get("set-cookie")).toBeNull();

    // Service-level linking refuses 2FA-enabled accounts without committing to oauth_identities
    const services = createRuntimeServices(env, {
      APP_ENV: "production",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "https://derbent.example.com",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });
    await expect(
      services.authService.loginWithOAuth(
        "attacker@example.com",
        "github",
        "gh-attacker-1",
        null,
        "203.0.113.10",
        "Browser",
        mfaUser.id,
      ),
    ).rejects.toThrow(/two-factor/i);
    expect(await new OAuthIdentityRepository(db).findByProviderUser("github", "gh-attacker-1")).toBeNull();

    // Redirect sanitizer blocks chaining into /auth/* and /api/* across relative, percent-encoded, and absolute BASE_URL inputs
    expect(sanitizeRedirect("/auth/github?intent=link")).toBe("/");
    expect(sanitizeRedirect("/./auth/google")).toBe("/");
    expect(sanitizeRedirect("/foo/../api/auth/dashboard")).toBe("/");
    expect(sanitizeRedirect("/%61uth/github")).toBe("/");
    expect(sanitizeRedirect("/%61pi/health")).toBe("/");
    expect(sanitizeRedirect("/foo/%2e%2e/auth/google")).toBe("/");
    expect(sanitizeRedirect("/%2f/evil.com")).toBe("/");
    expect(sanitizeRedirect("/2fa/setup")).toBe("/2fa/setup");

    const ownBase = "https://derbent.example.com";
    expect(sanitizeRedirect("https://derbent.example.com/auth/github", [ownBase], ownBase)).toBe("/");
    expect(sanitizeRedirect("https://derbent.example.com/api/auth/dashboard", [ownBase], ownBase)).toBe("/");
    expect(sanitizeRedirect("https://derbent.example.com/%61uth/github", [ownBase], ownBase)).toBe("/");
    expect(sanitizeRedirect("https://derbent.example.com//evil.com", [ownBase], ownBase)).toBe("/");
    expect(sanitizeRedirect("https://derbent.example.com/2fa/setup?tab=1#top", [ownBase], ownBase)).toBe(
      "/2fa/setup?tab=1#top",
    );
    expect(
      sanitizeRedirect("https://acme.example.com/auth/callback", ["https://acme.example.com", ownBase], ownBase),
    ).toBe("https://acme.example.com/auth/callback");
  });

  it("emits an indistinguishable reg_verify_nonce Set-Cookie for existing accounts on POST /api/auth/register", async (): Promise<void> => {
    const existingUser: UserRecord = {
      id: "enum-existing",
      email: "existing@example.com",
      email_verified: 1,
      phash: "existing-phash",
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const env = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      DB: createMockDb({ users: [existingUser] }),
    });

    const existingRes = await app.request(
      "https://derbent.example.com/api/auth/register",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Probe-Agent",
        },
        body: JSON.stringify({
          email: "existing@example.com",
          password: "ValidPassword123!",
          confirmPassword: "ValidPassword123!",
          redirect: "/",
        }),
      },
      env,
    );

    expect(existingRes.status).toBe(201);
    const existingCookie = existingRes.headers.get("set-cookie") ?? "";
    expect(existingCookie).toContain(`__Host-${REG_VERIFY_NONCE_COOKIE_BASE}=`);
    expect(existingCookie).toContain("HttpOnly");
    expect(existingCookie).toContain("Secure");
  });

  it("blocks bound and unlinked OAuth logins when email_verified is 0 without overwriting phash", async (): Promise<void> => {
    const originalPhash = await hashPassword("OriginalPassword123!", 100000);
    const unverifiedUser: UserRecord = {
      id: "user-unverified-oauth",
      email: "unverified@example.com",
      email_verified: 0,
      phash: originalPhash,
      token_version: 2,
      metadata: '{"role":"staff"}',
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };
    const boundGoogle: OAuthIdentityRecord = {
      provider: "google",
      provider_user_id: "google-sub-unverified",
      user_id: unverifiedUser.id,
      email: unverifiedUser.email,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const db = createMockDb({ users: [unverifiedUser], oauthIdentities: [boundGoogle] });
    const env = createTestEnv({ DB: db });
    const services = createRuntimeServices(env, {
      APP_ENV: "development",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });

    // Bound OAuth identity must be rejected when email_verified = 0
    await expect(
      services.authService.loginWithOAuth(
        unverifiedUser.email,
        "google",
        "google-sub-unverified",
        null,
        "127.0.0.1",
        "Agent",
      ),
    ).rejects.toThrow(/verification is required/i);

    // Unlinked OAuth provider must NOT overwrite phash or silently bind to the unverified account
    await expect(
      services.authService.loginWithOAuth(unverifiedUser.email, "github", "gh-new-id", null, "127.0.0.1", "Agent"),
    ).rejects.toThrow(/verification is required/i);

    const userAfter = await new UserRepository(db).findById(unverifiedUser.id);
    expect(userAfter?.phash).toBe(originalPhash);
    expect(userAfter?.email_verified).toBe(0);
    expect(await new OAuthIdentityRepository(db).findByProviderUser("github", "gh-new-id")).toBeNull();
  });

  it("checks user_ver revocation before audit writes in verifySession, purges revoked KV sessions, and debounces hijack alerts", async (): Promise<void> => {
    const phash = await hashPassword("SessionTestPass123!", 100000);
    const activeUser: UserRecord = {
      id: "user-revoked-check",
      email: "privacy@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const auditLogs: AuditEntry[] = [];
    const { kv, store } = createMockKv();
    const db = createMockDb({ users: [activeUser], auditLogsOut: auditLogs });
    const env = createTestEnv({ DB: db, KV: kv });
    const services = createRuntimeServices(env, {
      APP_ENV: "development",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });

    const sessionId = await services.authService.login(
      activeUser.email,
      "SessionTestPass123!",
      "acme",
      "198.51.100.1",
      "Legit-UA",
    );
    expect(sessionId.requires2FA).toBe(false);
    if (sessionId.requires2FA) {
      return;
    }

    // Repeated UA mismatch against an active session debounces security_alert_hijack to 1 D1 insert
    auditLogs.length = 0;
    await expect(
      services.authService.verifySession(sessionId.sessionId, "acme", "198.51.100.2", "Attacker-UA"),
    ).rejects.toThrow(/client mismatch/i);
    await expect(
      services.authService.verifySession(sessionId.sessionId, "acme", "198.51.100.2", "Attacker-UA"),
    ).rejects.toThrow(/client mismatch/i);
    expect(auditLogs.filter((entry) => entry.action === "security_alert_hijack")).toHaveLength(1);

    // Once user is deleted/revoked (-1 tombstone), verifySession must NOT log PII and must purge the KV session
    auditLogs.length = 0;
    await services.userTokenVersionRepo.markUserRevoked(activeUser.id);
    await expect(
      services.authService.verifySession(sessionId.sessionId, "acme", "203.0.113.55", "Different-UA"),
    ).rejects.toThrow(/not found or locked/i);
    expect(auditLogs).toHaveLength(0);
    expect(store.has(`session:${sessionId.sessionId}`)).toBe(false);
  });

  it("rejects oversized JSON request bodies with 413 PAYLOAD_TOO_LARGE", async (): Promise<void> => {
    const env = createTestEnv();
    const oversizedPayload = JSON.stringify({
      email: "user@example.com",
      password: "Password123!",
      redirect: `/${"a".repeat(20_000)}`,
    });

    const res = await app.request(
      "http://localhost:7777/api/auth/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:7777",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Vitest-Agent",
        },
        body: oversizedPayload,
      },
      env,
    );

    expect(res.status).toBe(413);
    const body = v.parse(ErrorResponseSchema, await res.json());
    expect(body.error.code).toBe("PAYLOAD_TOO_LARGE");
  });

  it("blocks unclosed url(, CSS image-set(), comments, and overflow in SVG icons while allowing valid icons", (): void => {
    expect(
      isSafeSvg(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><defs><linearGradient id="g"><stop offset="0%" stop-color="#000"/></linearGradient></defs><path fill="url(#g)" mask="url(#m)" d="M0 0"/></svg>',
      ),
    ).toBe(true);

    expect(
      isSafeSvg(
        '<svg xmlns="http://www.w3.org/2000/svg"><path mask="url(#a), url(/api/auth/2fa/setup" d="M0 0"/></svg>',
      ),
    ).toBe(false);

    expect(
      isSafeSvg(
        '<svg xmlns="http://www.w3.org/2000/svg"><path mask=\'image-set("/api/auth/2fa/setup" 1x)\' d="M0 0"/></svg>',
      ),
    ).toBe(false);

    expect(isSafeSvg('<svg xmlns="http://www.w3.org/2000/svg" overflow="visible"><path d="M0 0"/></svg>')).toBe(false);

    expect(isSafeSvg('<svg xmlns="http://www.w3.org/2000/svg"><path fill="/*comment*/red" d="M0 0"/></svg>')).toBe(
      false,
    );
  });

  it("requires step-up password on 2fa/disable and revokes sessions after 5 failed password attempts on 2fa/enable", async (): Promise<void> => {
    const phash = await hashPassword("StepUpTwoFactor123!", 100000);
    const encryptedSecret = await encryptTotpSecret("JBSWY3DPEHPK3PXP", "test-encryption-key", "user-2fa-stepup");
    const enabledUser: UserRecord = {
      id: "user-2fa-stepup",
      email: "stepup@example.com",
      email_verified: 1,
      phash,
      token_version: 1,
      metadata: "{}",
      two_factor_secret: encryptedSecret,
      two_factor_enabled: 1,
      is_locked: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    const { kv } = createMockKv();
    const db = createMockDb({ users: [enabledUser] });
    const env = createTestEnv({ DB: db, KV: kv });
    const services = createRuntimeServices(env, {
      APP_ENV: "development",
      LOG_LEVEL: "warn",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    });

    const validCode = await generateHOTP("JBSWY3DPEHPK3PXP", Math.floor(Date.now() / 30000));

    // Omitting currentPassword on disableTwoFactor is rejected
    await expect(
      services.authService.disableTwoFactor(enabledUser.id, validCode, undefined, "127.0.0.1", "Agent"),
    ).rejects.toThrow(/current password is required/i);

    // Providing correct currentPassword + valid code succeeds
    await services.authService.disableTwoFactor(enabledUser.id, validCode, "StepUpTwoFactor123!", "127.0.0.1", "Agent");
    expect((await new UserRepository(db).findById(enabledUser.id))?.two_factor_enabled).toBe(0);

    // 5 wrong currentPassword attempts on enableTwoFactor revoke sessions via token_version increment
    await services.authService.saveTwoFactorSetupSecret(enabledUser.id, "JBSWY3DPEHPK3PXP");
    const versionBefore = (await new UserRepository(db).findById(enabledUser.id))?.token_version ?? 1;
    for (let i = 0; i < 4; i++) {
      await expect(
        services.authService.enableTwoFactor(enabledUser.id, validCode, "WrongPassword!", "127.0.0.1", "Agent"),
      ).rejects.toThrow(/incorrect current password/i);
    }
    await expect(
      services.authService.enableTwoFactor(enabledUser.id, validCode, "WrongPassword!", "127.0.0.1", "Agent"),
    ).rejects.toThrow(/too many failed password attempts/i);

    expect(await new UserTokenVersionRepository(kv).getUserVersion(enabledUser.id)).toBe(versionBefore + 1);
    expect(await services.authService.getTwoFactorSetupSecret(enabledUser.id)).toBeNull();
  });

  it("re-checks ALLOW_SIGNUPS on verifyEmailToken and preserves locked status on concurrent resetPassword", async (): Promise<void> => {
    const queuedEmails: EmailQueueMessage[] = [];
    const db = createMockDb();
    const { kv } = createMockKv();
    const openEnv = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      ALLOW_SIGNUPS: "true",
      DB: db,
      KV: kv,
      EMAIL_QUEUE: {
        send: async (msg: EmailQueueMessage): Promise<void> => {
          queuedEmails.push(msg);
        },
      } as unknown as Queue,
    });

    const regRes = await app.request(
      "https://derbent.example.com/api/auth/register",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Browser",
        },
        body: JSON.stringify({
          email: "late-verify@example.com",
          password: "LatePassword123!",
          confirmPassword: "LatePassword123!",
          redirect: "/",
        }),
      },
      openEnv,
    );
    expect(regRes.status).toBe(201);
    const verifyToken = queuedEmails[0]?.type === "verify_email" ? queuedEmails[0].token : "";
    const nonce = (regRes.headers.get("set-cookie") ?? "").match(/__Host-reg_verify_nonce=([^;]+)/)?.[1] ?? "";

    // Admin disables signups before the user clicks the verification link
    const closedEnv = createTestEnv({
      APP_ENV: "production",
      BASE_URL: "https://derbent.example.com",
      COOKIE_DOMAIN: ".example.com",
      ALLOW_SIGNUPS: "false",
      DB: db,
      KV: kv,
    });

    const verifyRes = await app.request(
      "https://derbent.example.com/api/auth/verify-email",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://derbent.example.com",
          "Sec-Fetch-Site": "same-origin",
          "User-Agent": "Browser",
          Cookie: `__Host-reg_verify_nonce=${nonce}`,
        },
        body: JSON.stringify({ token: verifyToken }),
      },
      closedEnv,
    );
    expect(verifyRes.status).toBe(403);
    expect(await new UserRepository(db).findByEmail("late-verify@example.com")).toBeNull();

    // UserRepository.updatePassword with requireUnlocked=true refuses locked accounts
    const lockedUser: UserRecord = {
      id: "user-concurrent-lock",
      email: "locked-race@example.com",
      email_verified: 1,
      phash: "old-hash",
      token_version: 3,
      metadata: "{}",
      two_factor_secret: null,
      two_factor_enabled: 0,
      is_locked: 1,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };
    const lockRepo = new UserRepository(createMockDb({ users: [lockedUser] }));
    await expect(lockRepo.updatePassword(lockedUser.id, "new-hash", true)).rejects.toThrow(/locked/i);
  });

  it("isolates AUTH_LIMITER by functional bucket, skips read/logout routes, sets Retry-After, and redirects OAuth 429s", async (): Promise<void> => {
    const seenKeys: string[] = [];
    const env = createTestEnv({
      AUTH_LIMITER: {
        limit: async ({ key }: { readonly key: string }): Promise<{ readonly success: boolean }> => {
          seenKeys.push(key);
          return { success: true };
        },
      } as unknown as RateLimit,
    });

    const jsonHeaders = {
      "Content-Type": "application/json",
      Origin: "http://localhost:7777",
      "Sec-Fetch-Site": "same-origin",
      "User-Agent": "Vitest-Agent",
      "cf-connecting-ip": "203.0.113.5",
    };

    // Read-only SPA bootstrap & logout routes must never consume AUTH_LIMITER quota
    await app.request("http://localhost:7777/api/auth/dashboard", { headers: jsonHeaders }, env);
    await app.request("http://localhost:7777/api/auth/context", { headers: jsonHeaders }, env);
    await app.request("http://localhost:7777/api/auth/2fa/setup", { headers: jsonHeaders }, env);
    await app.request(
      "http://localhost:7777/api/auth/logout",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({ redirect: "/" }) },
      env,
    );
    await app.request(
      "http://localhost:7777/api/auth/logout-all",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({ redirect: "/" }) },
      env,
    );
    expect(seenKeys).toEqual([]);

    // Sensitive routes use distinct functional buckets so flows do not cannibalize each other
    await app.request(
      "http://localhost:7777/api/auth/login",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({}) },
      env,
    );
    await app.request(
      "http://localhost:7777/api/auth/2fa/verify",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({}) },
      env,
    );
    await app.request(
      "http://localhost:7777/api/auth/forgot-password",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({}) },
      env,
    );
    await app.request(
      "http://localhost:7777/api/auth/verify-email",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({}) },
      env,
    );
    await app.request("http://localhost:7777/auth/github", { headers: { "cf-connecting-ip": "203.0.113.5" } }, env);

    expect(seenKeys).toEqual([
      "credentials:203.0.113.5",
      "2fa:203.0.113.5",
      "email:203.0.113.5",
      "token:203.0.113.5",
      "oauth:203.0.113.5",
    ]);

    // Exhausted JSON route returns 429 with Retry-After matching AUTH_RATE_LIMIT_PERIOD
    const blockedEnv = createTestEnv({
      AUTH_RATE_LIMIT_PERIOD: "10",
      AUTH_LIMITER: {
        limit: async (): Promise<{ readonly success: boolean }> => ({ success: false }),
      } as unknown as RateLimit,
    });

    const jsonBlockedRes = await app.request(
      "http://localhost:7777/api/auth/login",
      { method: "POST", headers: jsonHeaders, body: JSON.stringify({}) },
      blockedEnv,
    );
    expect(jsonBlockedRes.status).toBe(429);
    expect(jsonBlockedRes.headers.get("retry-after")).toBe("10");
    const blockedBody = v.parse(ErrorResponseSchema, await jsonBlockedRes.json());
    expect(blockedBody.error.code).toBe("TOO_MANY_REQUESTS");

    // Exhausted OAuth browser routes redirect back to /login with error=too_many_requests (preserving valid app_id/redirect)
    const oauthInitBlocked = await app.request(
      "http://localhost:7777/auth/github?app_id=acme&redirect=https%3A%2F%2Facme.example.com%2Fdash",
      { headers: { "cf-connecting-ip": "203.0.113.5" } },
      blockedEnv,
    );
    expect(oauthInitBlocked.status).toBe(302);
    expect(oauthInitBlocked.headers.get("location")).toBe(
      "/login?app_id=acme&redirect=https%3A%2F%2Facme.example.com%2Fdash&error=too_many_requests",
    );

    const oauthEvilRedirectBlocked = await app.request(
      "http://localhost:7777/auth/google?app_id=acme&redirect=https%3A%2F%2Fevil.example%2Fphish",
      { headers: { "cf-connecting-ip": "203.0.113.5" } },
      blockedEnv,
    );
    expect(oauthEvilRedirectBlocked.status).toBe(302);
    expect(oauthEvilRedirectBlocked.headers.get("location")).toBe("/login?app_id=acme&error=too_many_requests");

    const oauthCallbackBlocked = await app.request(
      "http://localhost:7777/auth/github/callback?code=abc&state=xyz",
      { headers: { "cf-connecting-ip": "203.0.113.5" } },
      blockedEnv,
    );
    expect(oauthCallbackBlocked.status).toBe(302);
    expect(oauthCallbackBlocked.headers.get("location")).toBe("/login?error=too_many_requests");
  });

  it("invalidates stale KV config cache on secret decryption or KV write errors and flags undecryptable secrets in GET /api/admin/settings", async (): Promise<void> => {
    const brokenGoogleSecret = await encryptSecret("old-google-secret", "retired-wrong-key", "GOOGLE_CLIENT_SECRET");
    const brokenResendSecret = await encryptSecret("old-resend-key", "retired-wrong-key", "RESEND_API_KEY");
    const db = createMockDb({
      settings: [
        { key: "ALLOW_LOGINS", value: "true", is_secret: 0 },
        { key: "GOOGLE_CLIENT_SECRET", value: brokenGoogleSecret, is_secret: 1 },
        { key: "RESEND_API_KEY", value: brokenResendSecret, is_secret: 1 },
      ],
    });
    const { kv, store } = createMockKv();

    // Seed a stale KV cache representing prior ALLOW_LOGINS = "true"
    store.set("derbent_config_cache", await encryptKV(JSON.stringify({ ALLOW_LOGINS: "true" }), "test-encryption-key"));

    const env = createTestEnv({
      DB: db,
      KV: kv,
      GOOGLE_CLIENT_SECRET: "env-google-secret",
      RESEND_API_KEY: "",
    });

    // Emergency kill-switch update while broken secrets exist must invalidate stale KV cache immediately
    const patchRes = await adminApp.request(
      "https://auth.internal/api/admin/settings",
      {
        method: "PATCH",
        headers: {
          Authorization: "Bearer test-master-key",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ALLOW_LOGINS: "false" }),
      },
      env,
    );
    expect(patchRes.status).toBe(200);
    expect(store.has("derbent_config_cache")).toBe(false);

    const effective = await resolveEffectiveConfig(env);
    expect(effective.ALLOW_LOGINS).toBe("false");
    expect(effective.GOOGLE_CLIENT_SECRET).toBe("env-google-secret");
    expect(effective.RESEND_API_KEY).toBeUndefined();

    // GET /api/admin/settings must honestly report env fallback + decryption_error flags
    const SettingsResponseSchema = v.object({
      success: v.literal(true),
      data: v.record(
        v.string(),
        v.object({
          value: v.string(),
          source: v.picklist(["database", "env"]),
          is_secret: v.boolean(),
          decryption_error: v.optional(v.literal(true)),
        }),
      ),
    });

    const getRes = await adminApp.request(
      "https://auth.internal/api/admin/settings",
      {
        headers: { Authorization: "Bearer test-master-key" },
      },
      env,
    );
    expect(getRes.status).toBe(200);
    const settingsPayload = v.parse(SettingsResponseSchema, await getRes.json());
    expect(settingsPayload.data.ALLOW_LOGINS).toEqual({
      value: "false",
      source: "database",
      is_secret: false,
    });
    expect(settingsPayload.data.GOOGLE_CLIENT_SECRET).toEqual({
      value: "********",
      source: "env",
      is_secret: true,
      decryption_error: true,
    });
    expect(settingsPayload.data.RESEND_API_KEY).toEqual({
      value: "",
      source: "database",
      is_secret: true,
      decryption_error: true,
    });

    // Clearing/replacing broken secrets restores clean KV caching and clears decryption_error flags
    const fixRes = await adminApp.request(
      "https://auth.internal/api/admin/settings",
      {
        method: "PATCH",
        headers: {
          Authorization: "Bearer test-master-key",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          GOOGLE_CLIENT_SECRET: null,
          RESEND_API_KEY: "re_fresh_valid_key",
        }),
      },
      env,
    );
    expect(fixRes.status).toBe(200);
    expect(store.has("derbent_config_cache")).toBe(true);

    const getAfterFixRes = await adminApp.request(
      "https://auth.internal/api/admin/settings",
      {
        headers: { Authorization: "Bearer test-master-key" },
      },
      env,
    );
    expect(getAfterFixRes.status).toBe(200);
    const fixedPayload = v.parse(SettingsResponseSchema, await getAfterFixRes.json());
    expect(fixedPayload.data.GOOGLE_CLIENT_SECRET).toEqual({
      value: "********",
      source: "env",
      is_secret: true,
    });
    expect(fixedPayload.data.RESEND_API_KEY).toEqual({
      value: "********",
      source: "database",
      is_secret: true,
    });

    // A transient kv.put failure during buildAndCacheConfig also invalidates any older KV cache entry
    const deleteCalls: string[] = [];
    const flakyKv = {
      get: async (key: string): Promise<string | null> => store.get(key) ?? null,
      put: async (): Promise<void> => {
        throw new Error("KV write unavailable");
      },
      delete: async (key: string): Promise<void> => {
        deleteCalls.push(key);
        store.delete(key);
      },
    } as unknown as KVNamespace;
    const flakyRepo = new SettingsRepository(db, flakyKv);
    await flakyRepo.buildAndCacheConfig("test-encryption-key");
    expect(deleteCalls).toContain("derbent_config_cache");
    expect(store.has("derbent_config_cache")).toBe(false);
  });
});
