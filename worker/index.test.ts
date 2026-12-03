import { app } from "@worker/index";
import { clearDynamicConfigCache } from "@worker/middleware/config.middleware";
import { UserRepository } from "@worker/repositories/user.repository";
import type { AppRecord, DerbentConfig, UserRecord } from "@worker/types/models";
import { buildCookieOptions, buildHostCookieOptions } from "@worker/utils/cookie";
import { decryptKV, encryptKV, hashPassword } from "@worker/utils/crypto";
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
  data: v.object({
    status: v.literal("authenticated"),
    appId: v.string(),
    redirect: v.string(),
  }),
});

const SSO_APP: AppRecord = {
  id: "sso",
  name: "Single sign-on",
  description: "Your one account for all our apps.",
  icon: null,
  prod_url: "https://derbent.zerdalu.com",
  dev_url: "http://localhost:7777",
  allow_signups: 1,
  allow_logins: 1,
  created_at: "2026-01-01 00:00:00",
  updated_at: "2026-01-01 00:00:00",
};

interface MockDbOptions {
  readonly users?: readonly UserRecord[];
  readonly apps?: readonly AppRecord[];
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function createMockDb(options: MockDbOptions = {}): D1Database {
  const apps = new Map<string, AppRecord>((options.apps ?? [SSO_APP]).map((entry) => [entry.id, entry]));
  const users = new Map<string, UserRecord>((options.users ?? []).map((entry) => [entry.id, entry]));
  const counters = new Map<string, { count: number; expiresAt: number }>();

  const makeStatement = (sql: string, boundArgs: readonly unknown[] = []) => {
    const normalizedSql = sql.replace(/\s+/g, " ").trim();

    const executeFirst = async <T>(): Promise<T | null> => {
      if (normalizedSql.startsWith("SELECT * FROM apps WHERE id = ?")) {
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

      if (normalizedSql.startsWith("SELECT * FROM users WHERE email = ? AND (app = ? OR app = 'sso')")) {
        const email = asString(boundArgs[0]);
        const appId = asString(boundArgs[1]);
        const matches = Array.from(users.values())
          .filter((entry) => entry.email === email && (entry.app === appId || entry.app === "sso"))
          .sort((a, b) => {
            if (b.email_verified !== a.email_verified) {
              return b.email_verified - a.email_verified;
            }
            return Number(b.app === "sso") - Number(a.app === "sso");
          });
        return (matches[0] ?? null) as T | null;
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

    const executeAll = async <T>(): Promise<{ readonly results: T[] }> => {
      if (normalizedSql.startsWith("SELECT * FROM apps")) {
        return { results: Array.from(apps.values()) as T[] };
      }
      return { results: [] };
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

function createTestEnv(overrides: Partial<CloudflareBindings> = {}): CloudflareBindings {
  const { kv } = createMockKv();
  return {
    ASSETS: {} as Fetcher,
    APP_ENV: "development",
    LOG_LEVEL: "warn",
    APP_NAME: "Derbent",
    BASE_URL: "http://localhost:7777",
    USE_DYNAMIC_CONFIG: "true",
    PBKDF2_ITERATIONS: "100000",
    AUDIT_LOG_RETENTION_DAYS: "30",
    COOKIE_DOMAIN: "localhost",
    RESEND_DOMAIN: "destek.zerdalu.com",
    RESEND_API_KEY: "",
    DERBENT_API_KEY: "test-master-key",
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
});

describe("cookie options and crypto helpers", () => {
  it("omits Secure and Domain in development so localhost browsers persist session cookies", (): void => {
    const devConfig: DerbentConfig = {
      APP_ENV: "development",
      LOG_LEVEL: "debug",
      APP_NAME: "Derbent",
      BASE_URL: "http://localhost:7777",
      COOKIE_DOMAIN: "localhost",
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

  it("round-trips encrypted KV payloads", async (): Promise<void> => {
    const encrypted = await encryptKV(JSON.stringify({ APP_NAME: "Derbent" }), "secret-key");
    const decrypted = await decryptKV(encrypted, "secret-key");
    expect(decrypted).toBe(JSON.stringify({ APP_NAME: "Derbent" }));
  });
});

describe("auth flows", () => {
  it("authenticates password login in local dev and sets a non-Secure host-only session cookie", async (): Promise<void> => {
    const phash = await hashPassword("correct-horse-battery", 100000);
    const user: UserRecord = {
      id: "user-1",
      app: "sso",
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
          appId: "sso",
          redirect: "/",
        }),
      },
      env,
    );

    expect(response.status).toBe(200);
    const payload = v.parse(LoginSuccessResponseSchema, await response.json());
    expect(payload.data).toEqual({
      status: "authenticated",
      appId: "sso",
      redirect: "/",
    });

    const setCookieHeader = response.headers.get("set-cookie") ?? "";
    expect(setCookieHeader).toContain("session_sso=");
    expect(setCookieHeader).toContain("HttpOnly");
    expect(setCookieHeader).not.toContain("Secure");
    expect(setCookieHeader).not.toContain("Domain=");

    const storedSessionKeys = Array.from(store.keys()).filter((key) => key.startsWith("session:"));
    expect(storedSessionKeys).toHaveLength(1);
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
      app: "sso",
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
