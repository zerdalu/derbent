import type { SettingRecord } from "@worker/types/models";
import { decryptKV, decryptSecret, encryptKV, encryptSecret } from "@worker/utils/crypto";
import * as v from "valibot";

const ConfigMapSchema = v.record(v.string(), v.string());

export type SettingMutation =
  | { readonly type: "upsert"; readonly key: string; readonly value: string; readonly isSecret: boolean }
  | { readonly type: "delete"; readonly key: string };

export interface LoadedDynamicConfig {
  readonly config: Record<string, string>;
  readonly failedSecretKeys: readonly string[];
}

export class SettingsRepository {
  private readonly cacheKey = "derbent_config_cache";
  private readonly db: D1Database;
  private readonly kv: KVNamespace;

  constructor(db: D1Database, kv: KVNamespace) {
    this.db = db;
    this.kv = kv;
  }

  async getAll(): Promise<readonly SettingRecord[]> {
    const { results } = await this.db.prepare("SELECT key, value, is_secret FROM settings").all<SettingRecord>();
    return results || [];
  }

  async update(key: string, value: string, isSecret: boolean, masterKey?: string): Promise<void> {
    const storedValue = isSecret ? await encryptSecret(value, masterKey ?? "", key) : value;
    await this.db
      .prepare(
        `INSERT INTO settings (key, value, is_secret)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, is_secret = excluded.is_secret`,
      )
      .bind(key, storedValue, isSecret ? 1 : 0)
      .run();
  }

  async delete(key: string): Promise<void> {
    await this.db.prepare("DELETE FROM settings WHERE key = ?").bind(key).run();
  }

  async applyMutationsBatch(mutations: readonly SettingMutation[], masterKey: string): Promise<void> {
    if (mutations.length === 0) {
      return;
    }

    const statements: D1PreparedStatement[] = [];
    for (const mutation of mutations) {
      if (mutation.type === "delete") {
        statements.push(this.db.prepare("DELETE FROM settings WHERE key = ?").bind(mutation.key));
      } else {
        const storedValue = mutation.isSecret
          ? await encryptSecret(mutation.value, masterKey, mutation.key)
          : mutation.value;
        statements.push(
          this.db
            .prepare(
              `INSERT INTO settings (key, value, is_secret)
               VALUES (?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value, is_secret = excluded.is_secret`,
            )
            .bind(mutation.key, storedValue, mutation.isSecret ? 1 : 0),
        );
      }
    }

    await this.db.batch(statements);
  }

  async getCachedConfig(masterKey: string): Promise<Record<string, string> | null> {
    const encryptedCache = await this.kv.get(this.cacheKey);
    if (!encryptedCache) {
      return null;
    }

    try {
      const decryptedString = await decryptKV(encryptedCache, masterKey);
      const rawParsed: unknown = JSON.parse(decryptedString);
      const result = v.safeParse(ConfigMapSchema, rawParsed);
      return result.success ? result.output : null;
    } catch (error: unknown) {
      if (error instanceof Error) {
        console.error("[SettingsRepo] Failed to decrypt or parse config cache:", error.message);
      }
      return null;
    }
  }

  async loadDecryptedConfig(masterKey: string): Promise<LoadedDynamicConfig> {
    const records = await this.getAll();
    const configMap: Record<string, string> = {};
    const failedSecretKeys: string[] = [];

    for (const record of records) {
      if (record.value === null) {
        continue;
      }

      if (record.is_secret === 1) {
        try {
          configMap[record.key] = await decryptSecret(record.value, masterKey, record.key);
        } catch (error: unknown) {
          failedSecretKeys.push(record.key);
          if (error instanceof Error) {
            console.error(`[SettingsRepo] Failed to decrypt secret setting '${record.key}':`, error.message);
          }
        }
      } else {
        configMap[record.key] = record.value;
      }
    }

    return { config: configMap, failedSecretKeys };
  }

  async buildAndCacheConfig(masterKey: string): Promise<Record<string, string>> {
    const { config: configMap, failedSecretKeys } = await this.loadDecryptedConfig(masterKey);

    if (failedSecretKeys.length > 0) {
      console.warn("[SettingsRepo] Invalidating KV config cache due to secret decryption error.");
      try {
        await this.invalidateCache();
      } catch (error: unknown) {
        if (error instanceof Error) {
          console.error("[SettingsRepo] Failed to invalidate stale config cache:", error.message);
        }
      }
      return configMap;
    }

    try {
      const encryptedString = await encryptKV(JSON.stringify(configMap), masterKey);
      await this.kv.put(this.cacheKey, encryptedString, { expirationTtl: 2592000 });
    } catch (error: unknown) {
      if (error instanceof Error) {
        console.error("[SettingsRepo] Failed to encrypt and cache config:", error.message);
      }
      try {
        await this.invalidateCache();
      } catch (invalidateError: unknown) {
        if (invalidateError instanceof Error) {
          console.error("[SettingsRepo] Failed to invalidate config cache after write error:", invalidateError.message);
        }
      }
    }

    return configMap;
  }

  async invalidateCache(): Promise<void> {
    await this.kv.delete(this.cacheKey);
  }
}
