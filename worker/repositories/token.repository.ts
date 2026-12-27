import { decryptTotpSecret, encryptTotpSecret, hashToken } from "@worker/utils/crypto";
import { normalizeRateLimitIp } from "@worker/utils/ip";
import * as v from "valibot";

const VersionedUserTokenSchema = v.object({
  userId: v.string(),
  tokenVersion: v.number(),
  pendingPhash: v.optional(v.string()),
});

export type VersionedUserToken = v.InferOutput<typeof VersionedUserTokenSchema>;

const PendingRegistrationTokenSchema = v.object({
  kind: v.literal("pending_registration"),
  email: v.string(),
  phash: v.string(),
  browserNonceHash: v.string(),
  appId: v.optional(v.nullable(v.string()), null),
});

const LegacyVerifyTokenSchema = v.object({
  kind: v.literal("legacy_verify"),
  userId: v.string(),
  tokenVersion: v.number(),
  pendingPhash: v.optional(v.string()),
  browserNonceHash: v.optional(v.string()),
});

const EmailVerificationTokenSchema = v.variant("kind", [PendingRegistrationTokenSchema, LegacyVerifyTokenSchema]);

export type PendingRegistrationToken = v.InferOutput<typeof PendingRegistrationTokenSchema>;
export type LegacyVerifyToken = v.InferOutput<typeof LegacyVerifyTokenSchema>;
export type EmailVerificationToken = v.InferOutput<typeof EmailVerificationTokenSchema>;

const OAuthStateTokenSchema = v.object({
  provider: v.picklist(["github", "google"]),
  nonce: v.string(),
  codeVerifier: v.string(),
  appId: v.nullable(v.string()),
  redirect: v.string(),
  linkUserId: v.nullable(v.string()),
});

export type OAuthStateToken = v.InferOutput<typeof OAuthStateTokenSchema>;

const TwoFactorLoginPayloadSchema = v.object({
  userId: v.string(),
  appId: v.optional(v.nullable(v.string()), null),
  ip: v.string(),
  userAgent: v.string(),
  tokenVersion: v.number(),
  attempts: v.optional(v.number(), 0),
});

export type TwoFactorLoginPayload = v.InferInput<typeof TwoFactorLoginPayloadSchema>;
export type TwoFactorLoginRecord = v.InferOutput<typeof TwoFactorLoginPayloadSchema>;

export interface AdminAuthFailureCounts {
  readonly ipFailures: number;
  readonly globalFailures: number;
}

function escapeLikePattern(raw: string): string {
  return raw.replace(/[\\%_]/g, "\\$&");
}

function parseVersionedUserToken(raw: string | null): VersionedUserToken | null {
  if (!raw) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    const result = v.safeParse(VersionedUserTokenSchema, parsed);
    return result.success ? result.output : null;
  } catch {
    return null;
  }
}

function parseEmailVerificationToken(raw: string | null): EmailVerificationToken | null {
  if (!raw) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    const typedResult = v.safeParse(EmailVerificationTokenSchema, parsed);
    if (typedResult.success) {
      return typedResult.output;
    }

    // Backwards-compatible parsing for in-flight pre-migration verification tokens
    const legacyResult = v.safeParse(VersionedUserTokenSchema, parsed);
    if (legacyResult.success) {
      return {
        kind: "legacy_verify",
        userId: legacyResult.output.userId,
        tokenVersion: legacyResult.output.tokenVersion,
        pendingPhash: legacyResult.output.pendingPhash,
      };
    }

    return null;
  } catch {
    return null;
  }
}

function parseOAuthStateToken(raw: string | null): OAuthStateToken | null {
  if (!raw) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    const result = v.safeParse(OAuthStateTokenSchema, parsed);
    return result.success ? result.output : null;
  } catch {
    return null;
  }
}

function parseTwoFactorLoginRecord(raw: string | null, attempts: number): TwoFactorLoginRecord | null {
  if (!raw) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    const result = v.safeParse(TwoFactorLoginPayloadSchema, parsed);
    if (!result.success) {
      return null;
    }
    return {
      ...result.output,
      attempts: Math.max(result.output.attempts, attempts),
    };
  } catch {
    return null;
  }
}

export class TokenRepository {
  private readonly db: D1Database;
  private readonly masterKey: string | undefined;

  constructor(db: D1Database, masterKey?: string) {
    this.db = db;
    this.masterKey = masterKey;
  }

  private async getHashedTokenKey(prefix: string, token: string): Promise<string> {
    const digest = await hashToken(token);
    return `${prefix}:${digest}`;
  }

  private async putToken(key: string, payload: string, ttlSeconds: number, attempts = 0): Promise<void> {
    const expiresAt = Date.now() + ttlSeconds * 1000;
    await this.db
      .prepare(
        `INSERT INTO auth_tokens (key, payload, attempts, expires_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           payload = excluded.payload,
           attempts = excluded.attempts,
           expires_at = excluded.expires_at`,
      )
      .bind(key, payload, attempts, expiresAt)
      .run();
  }

  private async tryAcquireCooldown(key: string, ttlSeconds: number): Promise<boolean> {
    const now = Date.now();
    const expiresAt = now + ttlSeconds * 1000;
    const row = await this.db
      .prepare(
        `INSERT INTO auth_tokens (key, payload, attempts, expires_at)
         VALUES (?, '1', 0, ?)
         ON CONFLICT(key) DO UPDATE SET
           payload = '1',
           attempts = 0,
           expires_at = excluded.expires_at
         WHERE auth_tokens.expires_at <= ?
         RETURNING key`,
      )
      .bind(key, expiresAt, now)
      .first<{ key: string }>();

    return row !== null;
  }

  private async getTokenRow(key: string): Promise<{ readonly payload: string; readonly attempts: number } | null> {
    return await this.db
      .prepare("SELECT payload, attempts FROM auth_tokens WHERE key = ? AND expires_at > ?")
      .bind(key, Date.now())
      .first<{ payload: string; attempts: number }>();
  }

  private async consumeTokenRow(key: string): Promise<{ readonly payload: string; readonly attempts: number } | null> {
    return await this.db
      .prepare("DELETE FROM auth_tokens WHERE key = ? AND expires_at > ? RETURNING payload, attempts")
      .bind(key, Date.now())
      .first<{ payload: string; attempts: number }>();
  }

  private async deleteToken(key: string): Promise<void> {
    await this.db.prepare("DELETE FROM auth_tokens WHERE key = ?").bind(key).run();
  }

  private async hasActiveToken(key: string): Promise<boolean> {
    const row = await this.db
      .prepare("SELECT 1 as present FROM auth_tokens WHERE key = ? AND expires_at > ?")
      .bind(key, Date.now())
      .first<{ present: number }>();
    return row !== null;
  }

  private async getCounterCount(key: string): Promise<number> {
    const row = await this.db
      .prepare("SELECT count FROM auth_counters WHERE key = ? AND expires_at > ?")
      .bind(key, Date.now())
      .first<{ count: number }>();

    return row && Number.isSafeInteger(row.count) && row.count > 0 ? row.count : 0;
  }

  private prepareIncrementCounter(key: string, now: number, expiresAt: number): D1PreparedStatement {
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

  private async incrementCounter(key: string, ttlSeconds: number): Promise<number> {
    const now = Date.now();
    const expiresAt = now + ttlSeconds * 1000;
    const row = await this.prepareIncrementCounter(key, now, expiresAt).first<{ count: number }>();
    return row?.count ?? 1;
  }

  private async clearCounter(key: string): Promise<void> {
    await this.db.prepare("DELETE FROM auth_counters WHERE key = ?").bind(key).run();
  }

  async savePendingRegistrationToken(
    token: string,
    email: string,
    phash: string,
    browserNonceHash: string,
    appId: string | null = null,
    ttlSeconds = 900,
  ): Promise<void> {
    const key = await this.getHashedTokenKey("verify_email", token);
    const payload: PendingRegistrationToken = {
      kind: "pending_registration",
      email: email.trim().toLowerCase(),
      phash,
      browserNonceHash,
      appId,
    };
    await this.putToken(key, JSON.stringify(payload), ttlSeconds);
  }

  async saveLegacyEmailVerificationToken(
    token: string,
    userId: string,
    tokenVersion: number,
    ttlSeconds = 900,
    pendingPhash?: string,
    browserNonceHash?: string,
  ): Promise<void> {
    const key = await this.getHashedTokenKey("verify_email", token);
    const payload: LegacyVerifyToken = {
      kind: "legacy_verify",
      userId,
      tokenVersion,
      ...(pendingPhash !== undefined ? { pendingPhash } : {}),
      ...(browserNonceHash !== undefined ? { browserNonceHash } : {}),
    };
    await this.putToken(key, JSON.stringify(payload), ttlSeconds);
  }

  async getVerifyTokenData(token: string): Promise<EmailVerificationToken | null> {
    const key = await this.getHashedTokenKey("verify_email", token);
    const row = await this.getTokenRow(key);
    return parseEmailVerificationToken(row?.payload ?? null);
  }

  async consumeVerifyToken(token: string): Promise<EmailVerificationToken | null> {
    const key = await this.getHashedTokenKey("verify_email", token);
    const row = await this.consumeTokenRow(key);
    return parseEmailVerificationToken(row?.payload ?? null);
  }

  async deleteEmailVerificationToken(token: string): Promise<void> {
    const key = await this.getHashedTokenKey("verify_email", token);
    await this.deleteToken(key);
  }

  async tryAcquireVerificationEmailCooldown(identifier: string, ttlSeconds = 60): Promise<boolean> {
    const key = await this.getHashedTokenKey("verify_email_cd", identifier.trim().toLowerCase());
    return this.tryAcquireCooldown(key, ttlSeconds);
  }

  async releaseVerificationEmailCooldown(identifier: string): Promise<void> {
    const key = await this.getHashedTokenKey("verify_email_cd", identifier.trim().toLowerCase());
    await this.deleteToken(key);
  }

  async saveOAuthStateToken(
    provider: "github" | "google",
    cookieToken: string,
    payload: Omit<OAuthStateToken, "provider">,
    ttlSeconds = 600,
  ): Promise<void> {
    const key = await this.getHashedTokenKey(`oauth_state_${provider}`, cookieToken);
    const fullPayload: OAuthStateToken = {
      provider,
      ...payload,
    };
    await this.putToken(key, JSON.stringify(fullPayload), ttlSeconds);
  }

  async consumeOAuthStateToken(provider: "github" | "google", cookieToken: string): Promise<OAuthStateToken | null> {
    const key = await this.getHashedTokenKey(`oauth_state_${provider}`, cookieToken);
    const row = await this.consumeTokenRow(key);
    const parsed = parseOAuthStateToken(row?.payload ?? null);
    if (!parsed || parsed.provider !== provider) {
      return null;
    }
    return parsed;
  }

  async savePasswordResetToken(token: string, userId: string, tokenVersion: number, ttlSeconds = 900): Promise<void> {
    const key = await this.getHashedTokenKey("reset_pwd", token);
    await this.putToken(key, JSON.stringify({ userId, tokenVersion }), ttlSeconds);
  }

  async getResetTokenData(token: string): Promise<VersionedUserToken | null> {
    const key = await this.getHashedTokenKey("reset_pwd", token);
    const row = await this.getTokenRow(key);
    return parseVersionedUserToken(row?.payload ?? null);
  }

  async consumeResetToken(token: string): Promise<VersionedUserToken | null> {
    const key = await this.getHashedTokenKey("reset_pwd", token);
    const row = await this.consumeTokenRow(key);
    return parseVersionedUserToken(row?.payload ?? null);
  }

  async deletePasswordResetToken(token: string): Promise<void> {
    const key = await this.getHashedTokenKey("reset_pwd", token);
    await this.deleteToken(key);
  }

  async tryAcquirePasswordResetCooldown(userId: string, ttlSeconds = 60): Promise<boolean> {
    return this.tryAcquireCooldown(`reset_pwd_cd:${userId}`, ttlSeconds);
  }

  async releasePasswordResetCooldown(userId: string): Promise<void> {
    await this.deleteToken(`reset_pwd_cd:${userId}`);
  }

  async saveMagicLinkToken(token: string, userId: string, tokenVersion: number, ttlSeconds = 900): Promise<void> {
    const key = await this.getHashedTokenKey("magic_link", token);
    await this.putToken(key, JSON.stringify({ userId, tokenVersion }), ttlSeconds);
  }

  async getMagicLinkTokenData(token: string): Promise<VersionedUserToken | null> {
    const key = await this.getHashedTokenKey("magic_link", token);
    const row = await this.getTokenRow(key);
    return parseVersionedUserToken(row?.payload ?? null);
  }

  async consumeMagicLinkToken(token: string): Promise<VersionedUserToken | null> {
    const key = await this.getHashedTokenKey("magic_link", token);
    const row = await this.consumeTokenRow(key);
    return parseVersionedUserToken(row?.payload ?? null);
  }

  async deleteMagicLinkToken(token: string): Promise<void> {
    const key = await this.getHashedTokenKey("magic_link", token);
    await this.deleteToken(key);
  }

  async tryAcquireMagicLinkCooldown(userId: string, ttlSeconds = 60): Promise<boolean> {
    return this.tryAcquireCooldown(`magic_link_cd:${userId}`, ttlSeconds);
  }

  async releaseMagicLinkCooldown(userId: string): Promise<void> {
    await this.deleteToken(`magic_link_cd:${userId}`);
  }

  async tryAcquireIpChangeNotice(sessionRef: string, ip: string, ttlSeconds = 86400): Promise<boolean> {
    const normalizedIp = normalizeRateLimitIp(ip);
    return this.tryAcquireCooldown(`ip_notice:${sessionRef}:${normalizedIp}`, ttlSeconds);
  }

  async tryAcquireHijackAlertNotice(sessionRef: string, userAgent: string, ttlSeconds = 300): Promise<boolean> {
    const uaDigest = await hashToken(userAgent);
    return this.tryAcquireCooldown(`hijack_notice:${sessionRef}:${uaDigest}`, ttlSeconds);
  }

  async hasLoggedIpChangeNotice(sessionId: string, ip: string): Promise<boolean> {
    const normalizedIp = normalizeRateLimitIp(ip);
    return this.hasActiveToken(`ip_notice:${sessionId}:${normalizedIp}`);
  }

  async markIpChangeNoticeLogged(sessionId: string, ip: string, ttlSeconds = 86400): Promise<void> {
    const normalizedIp = normalizeRateLimitIp(ip);
    await this.putToken(`ip_notice:${sessionId}:${normalizedIp}`, "1", ttlSeconds);
  }

  async saveTwoFactorSetupSecret(userId: string, secret: string, ttlSeconds = 900): Promise<void> {
    const storedSecret = await encryptTotpSecret(secret, this.masterKey, userId);
    await this.putToken(`2fa_setup:${userId}`, storedSecret, ttlSeconds);
  }

  async getTwoFactorSetupSecret(userId: string): Promise<string | null> {
    const row = await this.getTokenRow(`2fa_setup:${userId}`);
    if (!row) {
      return null;
    }
    try {
      return await decryptTotpSecret(row.payload, this.masterKey, userId);
    } catch {
      return null;
    }
  }

  async deleteTwoFactorSetupSecret(userId: string): Promise<void> {
    await this.deleteToken(`2fa_setup:${userId}`);
  }

  prepareDeleteTwoFactorSetupSecret(userId: string): D1PreparedStatement {
    return this.db.prepare("DELETE FROM auth_tokens WHERE key = ?").bind(`2fa_setup:${userId}`);
  }

  async prepareDeleteUserArtifacts(userId: string, email?: string): Promise<readonly D1PreparedStatement[]> {
    const escapedUserId = escapeLikePattern(userId);
    const emailCooldownKey = email ? await this.getHashedTokenKey("verify_email_cd", email.trim().toLowerCase()) : null;
    const deleteTokensStmt = emailCooldownKey
      ? this.db
          .prepare(
            `DELETE FROM auth_tokens
             WHERE key IN (?, ?, ?, ?, ?)
                OR key LIKE ? ESCAPE '\\'`,
          )
          .bind(
            `2fa_setup:${userId}`,
            `verify_email_cd:${userId}`,
            emailCooldownKey,
            `reset_pwd_cd:${userId}`,
            `magic_link_cd:${userId}`,
            `totp_used:${escapedUserId}:%`,
          )
      : this.db
          .prepare(
            `DELETE FROM auth_tokens
             WHERE key IN (?, ?, ?, ?)
                OR key LIKE ? ESCAPE '\\'`,
          )
          .bind(
            `2fa_setup:${userId}`,
            `verify_email_cd:${userId}`,
            `reset_pwd_cd:${userId}`,
            `magic_link_cd:${userId}`,
            `totp_used:${escapedUserId}:%`,
          );

    const deleteCountersStmt = this.db
      .prepare("DELETE FROM auth_counters WHERE key IN (?, ?)")
      .bind(`totp_attempts:${userId}`, `pwd_change_attempts:${userId}`);

    return [deleteTokensStmt, deleteCountersStmt];
  }

  async saveTwoFactorLoginToken(token: string, data: TwoFactorLoginPayload, ttlSeconds = 300): Promise<void> {
    const key = await this.getHashedTokenKey("2fa_login", token);
    const attempts = data.attempts ?? 0;
    await this.putToken(key, JSON.stringify({ ...data, attempts }), ttlSeconds, attempts);
  }

  async getTwoFactorLoginData(token: string): Promise<TwoFactorLoginRecord | null> {
    const key = await this.getHashedTokenKey("2fa_login", token);
    const row = await this.getTokenRow(key);
    if (!row) {
      return null;
    }
    return parseTwoFactorLoginRecord(row.payload, row.attempts);
  }

  async consumeTwoFactorLoginToken(token: string): Promise<TwoFactorLoginRecord | null> {
    const key = await this.getHashedTokenKey("2fa_login", token);
    const row = await this.consumeTokenRow(key);
    if (!row) {
      return null;
    }
    return parseTwoFactorLoginRecord(row.payload, row.attempts);
  }

  async incrementTwoFactorLoginAttempts(token: string): Promise<number> {
    const key = await this.getHashedTokenKey("2fa_login", token);
    const now = Date.now();
    const row = await this.db
      .prepare(
        `UPDATE auth_tokens
         SET attempts = attempts + 1
         WHERE key = ? AND expires_at > ?
         RETURNING attempts`,
      )
      .bind(key, now)
      .first<{ attempts: number }>();

    return row?.attempts ?? 1;
  }

  async deleteTwoFactorLoginToken(token: string): Promise<void> {
    const key = await this.getHashedTokenKey("2fa_login", token);
    await this.deleteToken(key);
  }

  async getTotpActionAttempts(userId: string): Promise<number> {
    return this.getCounterCount(`totp_attempts:${userId}`);
  }

  async incrementTotpActionAttempts(userId: string, ttlSeconds = 300): Promise<number> {
    return this.incrementCounter(`totp_attempts:${userId}`, ttlSeconds);
  }

  async clearTotpActionAttempts(userId: string): Promise<void> {
    await this.clearCounter(`totp_attempts:${userId}`);
  }

  async getPasswordChangeAttempts(userId: string): Promise<number> {
    return this.getCounterCount(`pwd_change_attempts:${userId}`);
  }

  async incrementPasswordChangeAttempts(userId: string, ttlSeconds = 900): Promise<number> {
    return this.incrementCounter(`pwd_change_attempts:${userId}`, ttlSeconds);
  }

  async clearPasswordChangeAttempts(userId: string): Promise<void> {
    await this.clearCounter(`pwd_change_attempts:${userId}`);
  }

  async getAdminAuthFailureCounts(rawIp: string): Promise<AdminAuthFailureCounts> {
    const now = Date.now();
    const ipKey = `admin_auth_fail:ip:${normalizeRateLimitIp(rawIp, "service-binding")}`;
    const globalKey = "admin_auth_fail:global";

    const { results } = await this.db
      .prepare("SELECT key, count FROM auth_counters WHERE key IN (?, ?) AND expires_at > ?")
      .bind(ipKey, globalKey, now)
      .all<{ key: string; count: number }>();

    let ipFailures = 0;
    let globalFailures = 0;

    for (const row of results || []) {
      const safeCount = Number.isSafeInteger(row.count) && row.count > 0 ? row.count : 0;
      if (row.key === ipKey) {
        ipFailures = safeCount;
      } else if (row.key === globalKey) {
        globalFailures = safeCount;
      }
    }

    return { ipFailures, globalFailures };
  }

  async incrementAdminAuthFailures(rawIp: string, ttlSeconds = 300): Promise<AdminAuthFailureCounts> {
    const now = Date.now();
    const expiresAt = now + ttlSeconds * 1000;
    const ipKey = `admin_auth_fail:ip:${normalizeRateLimitIp(rawIp, "service-binding")}`;
    const globalKey = "admin_auth_fail:global";

    const [ipResult, globalResult] = await this.db.batch<{ count: number }>([
      this.prepareIncrementCounter(ipKey, now, expiresAt),
      this.prepareIncrementCounter(globalKey, now, expiresAt),
    ]);

    return {
      ipFailures: ipResult?.results?.[0]?.count ?? 1,
      globalFailures: globalResult?.results?.[0]?.count ?? 1,
    };
  }

  /**
   * Atomically claims a TOTP code for single-use replay protection.
   * Returns true if the code was newly claimed, or false if already active in the replay window.
   */
  async tryMarkTotpCodeUsed(userId: string, code: string, ttlSeconds = 90): Promise<boolean> {
    return this.tryAcquireCooldown(`totp_used:${userId}:${code}`, ttlSeconds);
  }

  async isTotpCodeUsed(userId: string, code: string): Promise<boolean> {
    return this.hasActiveToken(`totp_used:${userId}:${code}`);
  }

  async markTotpCodeUsed(userId: string, code: string, ttlSeconds = 90): Promise<void> {
    await this.putToken(`totp_used:${userId}:${code}`, "1", ttlSeconds);
  }

  async pruneExpired(batchSize = 1000, maxBatches = 100): Promise<number> {
    let totalDeleted = 0;
    try {
      for (let i = 0; i < maxBatches; i++) {
        const result = await this.db
          .prepare(
            `DELETE FROM auth_tokens
             WHERE key IN (
               SELECT key FROM auth_tokens WHERE expires_at <= ? LIMIT ?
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
        console.error("[TokenRepo] Failed to prune expired tokens:", error.message);
      }
      return totalDeleted;
    }
  }
}
