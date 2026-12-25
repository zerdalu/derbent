import { normalizeRateLimitIp } from "@worker/utils/ip";

export interface LoginAttemptCounts {
  readonly ipAttempts: number;
  readonly emailAttempts: number;
}

export class LoginAttemptRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  private getKey(email: string, ip: string): string {
    const normalizedEmail = email.toLowerCase().trim();
    const normalizedIp = normalizeRateLimitIp(ip);
    return `login_attempt:${normalizedEmail}:${normalizedIp}`;
  }

  private getEmailKey(email: string): string {
    const normalizedEmail = email.toLowerCase().trim();
    return `login_attempt_email:${normalizedEmail}`;
  }

  private async readActiveCount(key: string, now: number): Promise<number> {
    const row = await this.db
      .prepare("SELECT count FROM auth_counters WHERE key = ? AND expires_at > ?")
      .bind(key, now)
      .first<{ count: number }>();

    return row && Number.isSafeInteger(row.count) && row.count > 0 ? row.count : 0;
  }

  private prepareIncrementKey(key: string, now: number, expiresAt: number): D1PreparedStatement {
    return this.db
      .prepare(
        `INSERT INTO auth_counters (key, count, expires_at)
         VALUES (?, 1, ?)
         ON CONFLICT(key) DO UPDATE SET
           count = CASE WHEN auth_counters.expires_at <= ? THEN 1 ELSE auth_counters.count + 1 END,
           expires_at = CASE WHEN auth_counters.expires_at <= ? THEN excluded.expires_at ELSE auth_counters.expires_at END
         RETURNING count`,
      )
      .bind(key, expiresAt, now, now);
  }

  async getAttempts(email: string, ip: string): Promise<number> {
    return this.readActiveCount(this.getKey(email, ip), Date.now());
  }

  async getEmailAttempts(email: string): Promise<number> {
    return this.readActiveCount(this.getEmailKey(email), Date.now());
  }

  async getAttemptCounts(email: string, ip: string): Promise<LoginAttemptCounts> {
    const now = Date.now();
    const ipKey = this.getKey(email, ip);
    const emailKey = this.getEmailKey(email);

    const { results } = await this.db
      .prepare("SELECT key, count FROM auth_counters WHERE key IN (?, ?) AND expires_at > ?")
      .bind(ipKey, emailKey, now)
      .all<{ key: string; count: number }>();

    let ipAttempts = 0;
    let emailAttempts = 0;

    for (const row of results || []) {
      const safeCount = Number.isSafeInteger(row.count) && row.count > 0 ? row.count : 0;
      if (row.key === ipKey) {
        ipAttempts = safeCount;
      } else if (row.key === emailKey) {
        emailAttempts = safeCount;
      }
    }

    return { ipAttempts, emailAttempts };
  }

  async incrementAttempts(email: string, ip: string, ttlSeconds = 900): Promise<LoginAttemptCounts> {
    const now = Date.now();
    const expiresAt = now + ttlSeconds * 1000;
    const ipStmt = this.prepareIncrementKey(this.getKey(email, ip), now, expiresAt);
    const emailStmt = this.prepareIncrementKey(this.getEmailKey(email), now, expiresAt);

    const [ipResult, emailResult] = await this.db.batch<{ count: number }>([ipStmt, emailStmt]);

    return {
      ipAttempts: ipResult?.results?.[0]?.count ?? 1,
      emailAttempts: emailResult?.results?.[0]?.count ?? 1,
    };
  }

  async clearIpAttempts(email: string, ip: string): Promise<void> {
    await this.db.prepare("DELETE FROM auth_counters WHERE key = ?").bind(this.getKey(email, ip)).run();
  }

  async clearAttempts(email: string, ip: string): Promise<void> {
    await this.db
      .prepare("DELETE FROM auth_counters WHERE key IN (?, ?)")
      .bind(this.getKey(email, ip), this.getEmailKey(email))
      .run();
  }

  async pruneExpired(batchSize = 1000, maxBatches = 100): Promise<number> {
    let totalDeleted = 0;
    try {
      for (let i = 0; i < maxBatches; i++) {
        const result = await this.db
          .prepare(
            `DELETE FROM auth_counters
             WHERE key IN (
               SELECT key FROM auth_counters WHERE expires_at <= ? LIMIT ?
             )`,
          )
          .bind(Date.now(), batchSize)
          .run();

        const deleted = result.meta.changes;
        totalDeleted += deleted;
        if (deleted < batchSize) {
          break;
        }
      }
      return totalDeleted;
    } catch (error: unknown) {
      if (error instanceof Error) {
        console.error("[LoginAttemptRepo] Failed to prune expired counters:", error.message);
      }
      return totalDeleted;
    }
  }
}
