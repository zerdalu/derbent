import {
  SECRET_SETTING_KEYS,
  SettingKeys,
  type AdminSettingsMap,
  type AdminUpdateSettingsInput,
  type SettingKey,
} from "@shared/schemas/admin";
import { clearDynamicConfigCache } from "@worker/middleware/config.middleware";
import type { AuditLogRepository } from "@worker/repositories/audit-log.repository";
import type { SettingMutation, SettingsRepository } from "@worker/repositories/settings.repository";
import type { AdminActorContext, DerbentConfig } from "@worker/types/models";

const ORDERED_SETTING_KEYS: readonly SettingKey[] = [
  SettingKeys.AppEnv,
  SettingKeys.LogLevel,
  SettingKeys.AppName,
  SettingKeys.BaseUrl,
  SettingKeys.CookieDomain,
  SettingKeys.AllowSignups,
  SettingKeys.AllowLogins,
  SettingKeys.ResendDomain,
  SettingKeys.ResendApiKey,
  SettingKeys.GithubClientId,
  SettingKeys.GithubClientSecret,
  SettingKeys.GoogleClientId,
  SettingKeys.GoogleClientSecret,
  SettingKeys.Pbkdf2Iterations,
  SettingKeys.AuditLogRetentionDays,
];

function readConfigSetting(config: DerbentConfig, key: SettingKey): string | undefined {
  switch (key) {
    case SettingKeys.AppEnv:
      return config.APP_ENV;
    case SettingKeys.LogLevel:
      return config.LOG_LEVEL;
    case SettingKeys.AppName:
      return config.APP_NAME;
    case SettingKeys.BaseUrl:
      return config.BASE_URL;
    case SettingKeys.CookieDomain:
      return config.COOKIE_DOMAIN;
    case SettingKeys.AllowSignups:
      return config.ALLOW_SIGNUPS;
    case SettingKeys.AllowLogins:
      return config.ALLOW_LOGINS;
    case SettingKeys.ResendDomain:
      return config.RESEND_DOMAIN;
    case SettingKeys.ResendApiKey:
      return config.RESEND_API_KEY;
    case SettingKeys.GithubClientId:
      return config.GITHUB_CLIENT_ID;
    case SettingKeys.GithubClientSecret:
      return config.GITHUB_CLIENT_SECRET;
    case SettingKeys.GoogleClientId:
      return config.GOOGLE_CLIENT_ID;
    case SettingKeys.GoogleClientSecret:
      return config.GOOGLE_CLIENT_SECRET;
    case SettingKeys.Pbkdf2Iterations:
      return config.PBKDF2_ITERATIONS;
    case SettingKeys.AuditLogRetentionDays:
      return config.AUDIT_LOG_RETENTION_DAYS;
    default: {
      const _exhaustive: never = key;
      throw new Error(`Unhandled setting key: ${String(_exhaustive)}`);
    }
  }
}

function readUpdateSetting(updates: AdminUpdateSettingsInput, key: SettingKey): string | null | undefined {
  switch (key) {
    case SettingKeys.AppEnv:
      return undefined;
    case SettingKeys.LogLevel:
      return updates.LOG_LEVEL;
    case SettingKeys.AppName:
      return updates.APP_NAME;
    case SettingKeys.BaseUrl:
      return updates.BASE_URL;
    case SettingKeys.CookieDomain:
      return updates.COOKIE_DOMAIN;
    case SettingKeys.AllowSignups:
      return updates.ALLOW_SIGNUPS;
    case SettingKeys.AllowLogins:
      return updates.ALLOW_LOGINS;
    case SettingKeys.ResendDomain:
      return updates.RESEND_DOMAIN;
    case SettingKeys.ResendApiKey:
      return updates.RESEND_API_KEY;
    case SettingKeys.GithubClientId:
      return updates.GITHUB_CLIENT_ID;
    case SettingKeys.GithubClientSecret:
      return updates.GITHUB_CLIENT_SECRET;
    case SettingKeys.GoogleClientId:
      return updates.GOOGLE_CLIENT_ID;
    case SettingKeys.GoogleClientSecret:
      return updates.GOOGLE_CLIENT_SECRET;
    case SettingKeys.Pbkdf2Iterations:
      return updates.PBKDF2_ITERATIONS;
    case SettingKeys.AuditLogRetentionDays:
      return updates.AUDIT_LOG_RETENTION_DAYS;
    default: {
      const _exhaustive: never = key;
      throw new Error(`Unhandled setting key: ${String(_exhaustive)}`);
    }
  }
}

export class AdminSettingsService {
  private readonly settingsRepo: SettingsRepository;
  private readonly auditLogRepo: AuditLogRepository;

  constructor(settingsRepo: SettingsRepository, auditLogRepo: AuditLogRepository) {
    this.settingsRepo = settingsRepo;
    this.auditLogRepo = auditLogRepo;
  }

  async getSettings(
    effectiveConfig: DerbentConfig,
    useDynamicConfig = true,
    masterKey?: string,
  ): Promise<AdminSettingsMap> {
    const decryptedDbKeys = new Set<string>();
    const failedDbSecretKeys = new Set<string>();

    if (useDynamicConfig && masterKey?.trim()) {
      const loaded = await this.settingsRepo.loadDecryptedConfig(masterKey);
      for (const [key, value] of Object.entries(loaded.config)) {
        if (key !== SettingKeys.AppEnv && value.trim() !== "") {
          decryptedDbKeys.add(key);
        }
      }
      for (const failedKey of loaded.failedSecretKeys) {
        if (failedKey !== SettingKeys.AppEnv) {
          failedDbSecretKeys.add(failedKey);
        }
      }
    }

    const response: AdminSettingsMap = {};

    for (const key of ORDERED_SETTING_KEYS) {
      const rawValue = readConfigSetting(effectiveConfig, key);
      const isSecret = SECRET_SETTING_KEYS.includes(key);
      const hasDecryptionError = failedDbSecretKeys.has(key);

      if (rawValue === undefined) {
        if (hasDecryptionError) {
          response[key] = {
            value: "",
            source: "database",
            is_secret: isSecret,
            decryption_error: true,
          };
        }
        continue;
      }

      const isFromDb = key !== SettingKeys.AppEnv && decryptedDbKeys.has(key);
      response[key] = {
        value: isSecret && rawValue ? "********" : rawValue,
        source: isFromDb ? "database" : "env",
        is_secret: isSecret,
        ...(hasDecryptionError ? { decryption_error: true as const } : {}),
      };
    }

    return response;
  }

  async updateSettings(updates: AdminUpdateSettingsInput, masterKey: string, actor?: AdminActorContext): Promise<void> {
    const mutations: SettingMutation[] = [];
    const updatedKeys: string[] = [];

    for (const key of ORDERED_SETTING_KEYS) {
      if (key === SettingKeys.AppEnv) {
        continue;
      }

      const value = readUpdateSetting(updates, key);
      const isSecret = SECRET_SETTING_KEYS.includes(key);
      if (value === undefined || (isSecret && value === "********")) {
        continue;
      }

      const trimmed = value?.trim() ?? "";
      if (value === null || trimmed === "") {
        mutations.push({ type: "delete", key });
        updatedKeys.push(key);
      } else {
        mutations.push({ type: "upsert", key, value: trimmed, isSecret });
        updatedKeys.push(key);
      }
    }

    if (mutations.length > 0) {
      await this.settingsRepo.applyMutationsBatch(mutations, masterKey);
      await this.settingsRepo.buildAndCacheConfig(masterKey);
      clearDynamicConfigCache();
      await this.auditLogRepo.log({
        action: "admin_update_settings",
        ip: actor?.ip,
        userAgent: actor?.userAgent,
        details: { updatedKeys },
      });
    }
  }
}
