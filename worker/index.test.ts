import { AdminUpdateAppSchema } from "@shared/schemas/admin";
import { AuthContextDataSchema, DashboardDataSchema } from "@shared/schemas/auth";
import DerbentWorker, { adminApp, app } from "@worker/index";
import { clearDynamicConfigCache } from "@worker/middleware/config.middleware";
import { AppRepository, clearAppsCache } from "@worker/repositories/app.repository";
import { UserRepository } from "@worker/repositories/user.repository";
import type { AppRecord, DerbentConfig, UserRecord } from "@worker/types/models";
import {
  buildCookieOptions,
  buildHostCookieOptions,
  parseCookieHeaderAll,
  SESSION_COOKIE_NAME,
} from "@worker/utils/cookie";
import { decryptKV, decryptTotpSecret, encryptKV, encryptTotpSecret, hashPassword } from "@worker/utils/crypto";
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
  id: "lafyeri",
  name: "Lafyeri",
  description: "A comment engine for the edge",
  icon: null,
  prod_url: "https://lafyeri.zerdalu.com",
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
  prod_url: "https://admin.zerdalu.com",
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
  readonly auditLogsOut?: AuditEntry[];
  readonly onAppsSelect?: () => void;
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
        tokens.set(key, { payload: "{}", attempts: 0, expiresAt });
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
          "UPDATE users SET phash = ?, token_version = token_version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? RETURNING token_version",
        )
      ) {
        const phash = asString(boundArgs[0]);
        const id = asString(boundArgs[1]);
        const existing = users.get(id);
        if (!existing) {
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
      if (normalizedSql.startsWith("DELETE FROM auth_counters WHERE key IN (?, ?)")) {
        const key1 = asString(boundArgs[0]);
        const key2 = asString(boundArgs[1]);
        const deleted = Number(counters.delete(key1)) + Number(counters.delete(key2));
        return { success: true, meta: { changes: deleted } };
      }

      if (normalizedSql.startsWith("INSERT INTO auth_tokens")) {
        const key = asString(boundArgs[0]);
        const payload = asString(boundArgs[1]);
        const expiresAt = Number(boundArgs[2] ?? 0);
        tokens.set(key, { payload, attempts: 0, expiresAt });
        return { success: true, meta: { changes: 1 } };
      }

      if (normalizedSql.startsWith("DELETE FROM auth_tokens WHERE key = ?")) {
        const key = asString(boundArgs[0]);
        return { success: true, meta: { changes: Number(tokens.delete(key)) } };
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
    RESEND_DOMAIN: "mail.zerdalu.com",
    RESEND_API_KEY: "",
    DERBENT_API_KEY: "test-master-key",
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
      BASE_URL: "https://derbent.zerdalu.com",
      COOKIE_DOMAIN: ".zerdalu.com",
      DB: createMockDb({ auditLogsOut: auditLogs }),
      KV: kv,
    });
    const worker = new DerbentWorker(createMockExecutionContext(), prodEnv);

    // Public edge request carrying cf-connecting-ip / public hostname -> 404 NOT_FOUND
    const publicResponse = await worker.fetch(
      new Request("https://derbent.zerdalu.com/api/admin/apps", {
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
    expect(appsPayload.data[0]?.id).toBe("lafyeri");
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
      BASE_URL: "https://derbent.zerdalu.com",
      COOKIE_DOMAIN: ".zerdalu.com",
      ALLOW_SIGNUPS: "true",
      ALLOW_LOGINS: "true",
      PBKDF2_ITERATIONS: "100000",
      AUDIT_LOG_RETENTION_DAYS: "30",
    };

    const sessionOpts = buildCookieOptions(prodConfig, 86400);
    expect(sessionOpts.secure).toBe(true);
    expect(sessionOpts.domain).toBe(".zerdalu.com");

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

    const verified = await worker.verifySession(cookieHeader, "lafyeri", "127.0.0.1", "Vitest-Agent");
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.session.userId).toBe("user-1");
      expect(verified.session.email).toBe("user@example.com");
      expect("appId" in verified.session).toBe(false);
    }

    const loggedOut = await worker.logoutSession(cookieHeader);
    expect(loggedOut).toEqual({ ok: true });

    const afterLogout = await worker.verifySession(cookieHeader, "lafyeri", "127.0.0.1", "Vitest-Agent");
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
    expect(dashboardPayload.data.apps.map((entry) => entry.id)).toEqual(["lafyeri"]);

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
          appId: "lafyeri",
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
          appId: "lafyeri",
          redirect: "/",
        }),
      },
      disabledEnv,
    );
    expect(registerRes.status).toBe(403);

    const worker = new DerbentWorker(createMockExecutionContext(), disabledEnv);
    const rpcVerify = await worker.verifySession(cookieHeader, "lafyeri", "127.0.0.1", "Vitest-Agent");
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

  it("allows absolute redirects to BASE_URL when app_id is omitted and rejects untrusted origins", async (): Promise<void> => {
    const env = createTestEnv();

    const selfRes = await app.request(
      "http://localhost:7777/api/auth/context?redirect=http%3A%2F%2Flocalhost%3A7777%2F2fa%2Fsetup",
      undefined,
      env,
    );
    expect(selfRes.status).toBe(200);
    const selfPayload = v.parse(AuthContextResponseSchema, await selfRes.json());
    expect(selfPayload.data.appId).toBeNull();
    expect(selfPayload.data.redirect).toBe("http://localhost:7777/2fa/setup");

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
          appId: "lafyeri",
          redirect: "/",
        }),
      },
      env,
    );

    expect(response.status).toBe(200);
    const payload = v.parse(LoginRequiresTwoFactorResponseSchema, await response.json());
    expect(payload.data).toEqual({
      status: "requires_2fa",
      appId: "lafyeri",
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

    const firstLookup = await repo.findById("lafyeri");
    expect(firstLookup?.id).toBe("lafyeri");
    expect(d1SelectCount).toBe(1);
    expect(store.has("derbent_apps_cache")).toBe(true);

    clearAppsCache();
    const secondLookup = await repo.findById("lafyeri");
    expect(secondLookup?.id).toBe("lafyeri");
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
