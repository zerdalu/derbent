export const REVOKED_USER_TOKEN_VERSION = -1;

export class UserTokenVersionRepository {
  private readonly kv: KVNamespace;

  constructor(kv: KVNamespace) {
    this.kv = kv;
  }

  private getKey(userId: string): string {
    return `user_ver:${userId}`;
  }

  async getUserVersion(userId: string): Promise<number | null> {
    const val = await this.kv.get(this.getKey(userId));
    if (!val) {
      return null;
    }

    const parsed = Number.parseInt(val, 10);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }

  async setUserVersion(userId: string, version: number): Promise<void> {
    await this.kv.put(this.getKey(userId), String(version), { expirationTtl: 604800 });
  }

  async markUserRevoked(userId: string): Promise<void> {
    await this.setUserVersion(userId, REVOKED_USER_TOKEN_VERSION);
  }

  /**
   * Synchronizes KV token_version while preserving the -1 revocation tombstone for locked accounts.
   */
  async syncUserVersion(userId: string, isLocked: 0 | 1, version: number): Promise<void> {
    if (isLocked === 1) {
      await this.markUserRevoked(userId);
      return;
    }
    await this.setUserVersion(userId, version);
  }

  async clearUserVersion(userId: string): Promise<void> {
    await this.kv.delete(this.getKey(userId));
  }
}
