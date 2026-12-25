import type { OAuthIdentityRecord } from "@worker/types/models";

export interface CreateOAuthIdentityInput {
  readonly provider: string;
  readonly providerUserId: string;
  readonly userId: string;
  readonly email: string;
}

export class OAuthIdentityRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  private normalizeProvider(provider: string): string {
    return provider.trim().toLowerCase();
  }

  private normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  async findByProviderUser(provider: string, providerUserId: string): Promise<OAuthIdentityRecord | null> {
    return await this.db
      .prepare("SELECT * FROM oauth_identities WHERE provider = ? AND provider_user_id = ?")
      .bind(this.normalizeProvider(provider), providerUserId.trim())
      .first<OAuthIdentityRecord>();
  }

  async findByUserAndProvider(userId: string, provider: string): Promise<OAuthIdentityRecord | null> {
    return await this.db
      .prepare("SELECT * FROM oauth_identities WHERE user_id = ? AND provider = ?")
      .bind(userId, this.normalizeProvider(provider))
      .first<OAuthIdentityRecord>();
  }

  prepareCreate(input: CreateOAuthIdentityInput): D1PreparedStatement {
    return this.db
      .prepare(
        `INSERT INTO oauth_identities (provider, provider_user_id, user_id, email)
         VALUES (?, ?, ?, ?)`,
      )
      .bind(
        this.normalizeProvider(input.provider),
        input.providerUserId.trim(),
        input.userId,
        this.normalizeEmail(input.email),
      );
  }

  async create(input: CreateOAuthIdentityInput): Promise<void> {
    await this.prepareCreate(input).run();
  }

  async updateEmail(provider: string, providerUserId: string, email: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE oauth_identities
         SET email = ?, updated_at = CURRENT_TIMESTAMP
         WHERE provider = ? AND provider_user_id = ?`,
      )
      .bind(this.normalizeEmail(email), this.normalizeProvider(provider), providerUserId.trim())
      .run();
  }

  prepareDeleteByUserId(userId: string): D1PreparedStatement {
    return this.db.prepare("DELETE FROM oauth_identities WHERE user_id = ?").bind(userId);
  }
}
