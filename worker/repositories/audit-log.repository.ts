import type { AuditLogEntry, AuditLogRecord } from "@worker/types/models";

export class AuditLogRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  prepareLog(entry: AuditLogEntry): D1PreparedStatement {
    return this.db
      .prepare("INSERT INTO audit_logs (user_id, action, email, ip, user_agent, details) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(
        entry.userId ?? null,
        entry.action,
        entry.email ?? null,
        entry.ip ?? null,
        entry.userAgent ?? null,
        entry.details ? JSON.stringify(entry.details) : null,
      );
  }

  async log(entry: AuditLogEntry): Promise<void> {
    try {
      await this.prepareLog(entry).run();
    } catch (error: unknown) {
      if (error instanceof Error) {
        console.error("[AuditLog] Failed to write log:", error.message);
      }
    }
  }

  async prune(daysToKeep = 30, batchSize = 1000, maxBatches = 100): Promise<number> {
    const safeDays = Math.max(1, Math.trunc(daysToKeep));
    const cutoffModifier = `-${safeDays} days`;
    let totalDeleted = 0;

    try {
      for (let i = 0; i < maxBatches; i++) {
        const result = await this.db
          .prepare(
            `DELETE FROM audit_logs
             WHERE id IN (
               SELECT id FROM audit_logs WHERE created_at < datetime('now', ?) LIMIT ?
             )`,
          )
          .bind(cutoffModifier, batchSize)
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
        console.error("[AuditLog] Failed to prune logs:", error.message);
      }
      return totalDeleted;
    }
  }

  prepareAnonymizeByUserId(userId: string, email?: string): D1PreparedStatement {
    if (email) {
      const normalizedEmail = email.trim().toLowerCase();
      return this.db
        .prepare(
          "UPDATE audit_logs SET user_id = '[DELETED_USER]', email = NULL, ip = NULL, user_agent = NULL, details = NULL WHERE user_id = ? OR (user_id IS NULL AND email = ?)",
        )
        .bind(userId, normalizedEmail);
    }

    return this.db
      .prepare(
        "UPDATE audit_logs SET user_id = '[DELETED_USER]', email = NULL, ip = NULL, user_agent = NULL, details = NULL WHERE user_id = ?",
      )
      .bind(userId);
  }

  /**
   * Anonymizes audit records when a user is deleted to preserve an immutable compliance trail without retaining PII.
   */
  async anonymizeByUserId(userId: string, email?: string): Promise<void> {
    try {
      await this.prepareAnonymizeByUserId(userId, email).run();
    } catch (error: unknown) {
      if (error instanceof Error) {
        console.error("[AuditLog] Failed to anonymize logs for user:", error.message);
      }
    }
  }

  async findMany(limit: number, offset: number, action?: string): Promise<readonly AuditLogRecord[]> {
    let query = "SELECT * FROM audit_logs";
    const params: (string | number)[] = [];

    if (action) {
      query += " WHERE action = ?";
      params.push(action);
    }

    query += " ORDER BY created_at DESC LIMIT ? OFFSET ?";
    params.push(limit, offset);

    const { results } = await this.db
      .prepare(query)
      .bind(...params)
      .all<AuditLogRecord>();
    return results || [];
  }

  async count(action?: string): Promise<number> {
    let query = "SELECT COUNT(*) as total FROM audit_logs";
    const params: (string | number)[] = [];

    if (action) {
      query += " WHERE action = ?";
      params.push(action);
    }

    const result = await this.db
      .prepare(query)
      .bind(...params)
      .first<{ total: number }>();
    return result?.total || 0;
  }

  async findByUserId(userId: string, limit: number, offset: number): Promise<readonly AuditLogRecord[]> {
    const { results } = await this.db
      .prepare("SELECT * FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?")
      .bind(userId, limit, offset)
      .all<AuditLogRecord>();
    return results || [];
  }

  async countByUserId(userId: string): Promise<number> {
    const result = await this.db
      .prepare("SELECT COUNT(*) as total FROM audit_logs WHERE user_id = ?")
      .bind(userId)
      .first<{ total: number }>();
    return result?.total || 0;
  }

  async getDashboardStats(): Promise<{
    readonly failedLogins24h: number;
    readonly lockouts24h: number;
    readonly pwdResets24h: number;
  }> {
    const result = await this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN action IN ('login_failed', 'login_failed_locked', 'login_2fa_failed') THEN 1 ELSE 0 END) as failedLogins24h,
           SUM(CASE WHEN action = 'login_locked_out' THEN 1 ELSE 0 END) as lockouts24h,
           SUM(CASE WHEN action = 'password_reset_requested' THEN 1 ELSE 0 END) as pwdResets24h
         FROM audit_logs
         WHERE created_at >= datetime('now', '-1 day')`,
      )
      .first<{ failedLogins24h: number; lockouts24h: number; pwdResets24h: number }>();

    return {
      failedLogins24h: result?.failedLogins24h || 0,
      lockouts24h: result?.lockouts24h || 0,
      pwdResets24h: result?.pwdResets24h || 0,
    };
  }

  async getLoginsTrend(
    days: number,
  ): Promise<readonly { readonly date: string; readonly success: number; readonly failed: number }[]> {
    const safeDays = Math.max(1, Math.trunc(days));
    const { results } = await this.db
      .prepare(
        `SELECT
           DATE(created_at) as date,
           SUM(CASE WHEN action = 'login_success' THEN 1 ELSE 0 END) as success,
           SUM(CASE WHEN action IN ('login_failed', 'login_failed_locked', 'login_2fa_failed') THEN 1 ELSE 0 END) as failed
         FROM audit_logs
         WHERE action IN ('login_success', 'login_failed', 'login_failed_locked', 'login_2fa_failed')
           AND created_at >= date('now', ?)
         GROUP BY DATE(created_at)
         ORDER BY date ASC`,
      )
      .bind(`-${safeDays} days`)
      .all<{ date: string; success: number; failed: number }>();

    return results || [];
  }
}
