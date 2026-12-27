import type { AppRecord } from "@worker/types/models";
import * as v from "valibot";

const APPS_KV_CACHE_KEY = "derbent_apps_cache";
const APPS_KV_CACHE_TTL_SECONDS = 86400;
const ISOLATE_APPS_CACHE_TTL_MS = 5000;

const BinaryFlagSchema = v.union([v.literal(0), v.literal(1)]);

const AppRecordSchema = v.object({
  id: v.string(),
  name: v.string(),
  description: v.nullable(v.string()),
  icon: v.nullable(v.string()),
  prod_url: v.string(),
  dev_url: v.string(),
  allow_signups: BinaryFlagSchema,
  allow_logins: BinaryFlagSchema,
  show_on_dashboard: BinaryFlagSchema,
  created_at: v.string(),
  updated_at: v.string(),
});

const AppRecordListSchema = v.array(AppRecordSchema);

let isolateAppsCache: { readonly apps: readonly AppRecord[]; readonly expiresAt: number } | null = null;

export function clearAppsCache(): void {
  isolateAppsCache = null;
}

export class AppRepository {
  private readonly db: D1Database;
  private readonly kv: KVNamespace | undefined;

  constructor(db: D1Database, kv?: KVNamespace) {
    this.db = db;
    this.kv = kv;
  }

  private async invalidateCache(): Promise<void> {
    clearAppsCache();
    if (this.kv) {
      await this.kv.delete(APPS_KV_CACHE_KEY);
    }
  }

  async findAll(): Promise<readonly AppRecord[]> {
    const now = Date.now();
    if (isolateAppsCache && isolateAppsCache.expiresAt > now) {
      return isolateAppsCache.apps;
    }

    if (this.kv) {
      const cachedRaw = await this.kv.get(APPS_KV_CACHE_KEY);
      if (cachedRaw) {
        try {
          const parsedJson: unknown = JSON.parse(cachedRaw);
          const validated = v.safeParse(AppRecordListSchema, parsedJson);
          if (validated.success) {
            isolateAppsCache = {
              apps: validated.output,
              expiresAt: Date.now() + ISOLATE_APPS_CACHE_TTL_MS,
            };
            return validated.output;
          }
        } catch {
          // Fall through to D1 reload if cached JSON is malformed
        }
      }
    }

    const { results } = await this.db.prepare("SELECT * FROM apps ORDER BY created_at ASC").all<AppRecord>();
    const apps = results || [];

    if (this.kv) {
      try {
        await this.kv.put(APPS_KV_CACHE_KEY, JSON.stringify(apps), {
          expirationTtl: APPS_KV_CACHE_TTL_SECONDS,
        });
      } catch (error: unknown) {
        if (error instanceof Error) {
          console.error("[AppRepo] Failed to write apps cache to KV:", error.message);
        }
      }
    }

    isolateAppsCache = {
      apps,
      expiresAt: Date.now() + ISOLATE_APPS_CACHE_TTL_MS,
    };

    return apps;
  }

  async findById(id: string): Promise<AppRecord | null> {
    const apps = await this.findAll();
    return apps.find((app) => app.id === id) ?? null;
  }

  async create(app: Omit<AppRecord, "created_at" | "updated_at">): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO apps (id, name, description, icon, prod_url, dev_url, allow_signups, allow_logins, show_on_dashboard)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        app.id,
        app.name,
        app.description,
        app.icon,
        app.prod_url,
        app.dev_url,
        app.allow_signups,
        app.allow_logins,
        app.show_on_dashboard,
      )
      .run();
    await this.invalidateCache();
  }

  async update(
    id: string,
    data: Partial<Omit<AppRecord, "id" | "created_at" | "updated_at">>,
  ): Promise<AppRecord | null> {
    const updates: string[] = [];
    const params: (string | number | null)[] = [];

    if (data.name !== undefined) {
      updates.push("name = ?");
      params.push(data.name);
    }
    if (data.description !== undefined) {
      updates.push("description = ?");
      params.push(data.description);
    }
    if (data.icon !== undefined) {
      updates.push("icon = ?");
      params.push(data.icon);
    }
    if (data.prod_url !== undefined) {
      updates.push("prod_url = ?");
      params.push(data.prod_url);
    }
    if (data.dev_url !== undefined) {
      updates.push("dev_url = ?");
      params.push(data.dev_url);
    }
    if (data.allow_signups !== undefined) {
      updates.push("allow_signups = ?");
      params.push(data.allow_signups);
    }
    if (data.allow_logins !== undefined) {
      updates.push("allow_logins = ?");
      params.push(data.allow_logins);
    }
    if (data.show_on_dashboard !== undefined) {
      updates.push("show_on_dashboard = ?");
      params.push(data.show_on_dashboard);
    }

    if (updates.length > 0) {
      params.push(id);
      const query = `UPDATE apps SET ${updates.join(", ")}, updated_at = CURRENT_TIMESTAMP WHERE id = ?`;
      await this.db
        .prepare(query)
        .bind(...params)
        .run();
      await this.invalidateCache();
    }

    return this.findById(id);
  }

  async delete(id: string): Promise<void> {
    await this.db.prepare("DELETE FROM apps WHERE id = ?").bind(id).run();
    await this.invalidateCache();
  }
}
