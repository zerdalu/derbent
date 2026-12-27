import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as v from "valibot";

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const DEFAULT_CONFIG_FILENAME = "derbent.config.json";

export const DEFAULT_APP_NAME = "Derbent";
export const DEFAULT_DESCRIPTION = "Self-hosted authentication and SSO engine powered by Cloudflare Workers.";
export const DEFAULT_TAGLINE = "Security with care and ease";
export const DEFAULT_DEV_PORT = 7777;
export const DEFAULT_CRON = "0 0 * * *";
export const DEFAULT_RATE_LIMIT = { limit: 10, period: 60 } as const;

export const PLACEHOLDER_D1_ID = "00000000-0000-0000-0000-000000000000";
export const PLACEHOLDER_KV_ID = "00000000000000000000000000000000";
export const PLACEHOLDER_WORKER_NAME = "example-derbent";
export const PLACEHOLDER_DOMAIN_SUFFIX = "example.com";

const HOSTNAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;
const COOKIE_DOMAIN_RE = /^\.?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;
const CF_SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;
const RATE_LIMIT_NS_RE = /^[1-9][0-9]*$/;

const DerbentRawConfigSchema = v.object({
  appName: v.pipe(v.string(), v.trim(), v.minLength(1, "appName must not be empty.")),
  description: v.pipe(v.string(), v.trim(), v.minLength(1, "description must not be empty.")),
  tagline: v.optional(v.pipe(v.string(), v.trim(), v.minLength(1, "tagline must not be empty."))),
  domain: v.pipe(
    v.string(),
    v.trim(),
    v.regex(HOSTNAME_RE, "domain must be a valid hostname without scheme (e.g. derbent.yourdomain.com)."),
  ),
  cookieDomain: v.pipe(
    v.string(),
    v.trim(),
    v.regex(COOKIE_DOMAIN_RE, "cookieDomain must be a valid domain (e.g. .yourdomain.com)."),
  ),
  resendDomain: v.pipe(
    v.string(),
    v.trim(),
    v.regex(HOSTNAME_RE, "resendDomain must be a valid hostname (e.g. mail.yourdomain.com)."),
  ),
  devPort: v.pipe(
    v.number(),
    v.integer("devPort must be an integer."),
    v.minValue(1, "devPort must be between 1 and 65535."),
    v.maxValue(65535, "devPort must be between 1 and 65535."),
  ),
  cloudflare: v.object({
    profile: v.optional(v.pipe(v.string(), v.trim(), v.minLength(1, "cloudflare.profile must not be empty."))),
    workerName: v.pipe(
      v.string(),
      v.trim(),
      v.regex(CF_SLUG_RE, "cloudflare.workerName must use lowercase letters, digits, and hyphens."),
    ),
    d1: v.object({
      name: v.pipe(v.string(), v.trim(), v.minLength(1, "cloudflare.d1.name must not be empty.")),
      id: v.pipe(v.string(), v.trim(), v.minLength(1, "cloudflare.d1.id must not be empty.")),
    }),
    kv: v.object({
      id: v.pipe(v.string(), v.trim(), v.minLength(1, "cloudflare.kv.id must not be empty.")),
    }),
    emailQueue: v.pipe(
      v.string(),
      v.trim(),
      v.regex(CF_SLUG_RE, "cloudflare.emailQueue must use lowercase letters, digits, and hyphens."),
    ),
    rateLimitNamespace: v.pipe(
      v.string(),
      v.trim(),
      v.regex(RATE_LIMIT_NS_RE, "cloudflare.rateLimitNamespace must be a positive integer string (e.g. 1001)."),
    ),
    cron: v.optional(v.pipe(v.string(), v.trim(), v.minLength(1, "cloudflare.cron must not be empty."))),
    rateLimit: v.optional(
      v.object({
        limit: v.pipe(v.number(), v.integer(), v.minValue(1)),
        period: v.union([v.literal(10), v.literal(60)]),
      }),
    ),
  }),
  defaults: v.optional(
    v.object({
      useDynamicConfig: v.optional(v.boolean()),
      allowSignups: v.optional(v.boolean()),
      allowLogins: v.optional(v.boolean()),
      auditLogRetentionDays: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1))),
    }),
  ),
});

export type DerbentRawConfig = v.InferOutput<typeof DerbentRawConfigSchema>;

export interface DerbentInstanceConfig {
  readonly appName: string;
  readonly description: string;
  readonly tagline: string;
  readonly domain: string;
  readonly cookieDomain: string;
  readonly resendDomain: string;
  readonly devPort: number;
  readonly cloudflare: {
    readonly profile?: string;
    readonly workerName: string;
    readonly d1: {
      readonly name: string;
      readonly id: string;
    };
    readonly kv: {
      readonly id: string;
    };
    readonly emailQueue: string;
    readonly rateLimitNamespace: string;
    readonly cron: string;
    readonly rateLimit: {
      readonly limit: number;
      readonly period: 10 | 60;
    };
  };
  readonly defaults: {
    readonly useDynamicConfig: boolean;
    readonly allowSignups: boolean;
    readonly allowLogins: boolean;
    readonly auditLogRetentionDays: number;
  };
}

export interface LoadedDerbentConfig {
  readonly config: DerbentInstanceConfig;
  readonly configPath: string | null;
  readonly isFallback: boolean;
}

export interface DerivedDomainDefaults {
  readonly domain: string;
  readonly apexDomain: string;
  readonly brand: string;
  readonly projectName: string;
  readonly workerName: string;
  readonly cookieDomain: string;
  readonly resendDomain: string;
  readonly d1Name: string;
  readonly kvTitle: string;
  readonly emailQueue: string;
}

const FALLBACK_CONFIG: DerbentInstanceConfig = {
  appName: DEFAULT_APP_NAME,
  description: DEFAULT_DESCRIPTION,
  tagline: DEFAULT_TAGLINE,
  domain: `derbent.${PLACEHOLDER_DOMAIN_SUFFIX}`,
  cookieDomain: `.${PLACEHOLDER_DOMAIN_SUFFIX}`,
  resendDomain: `mail.${PLACEHOLDER_DOMAIN_SUFFIX}`,
  devPort: DEFAULT_DEV_PORT,
  cloudflare: {
    workerName: PLACEHOLDER_WORKER_NAME,
    d1: {
      name: `db-${PLACEHOLDER_WORKER_NAME}`,
      id: PLACEHOLDER_D1_ID,
    },
    kv: {
      id: PLACEHOLDER_KV_ID,
    },
    emailQueue: `${PLACEHOLDER_WORKER_NAME}-email-queue`,
    rateLimitNamespace: "1001",
    cron: DEFAULT_CRON,
    rateLimit: DEFAULT_RATE_LIMIT,
  },
  defaults: {
    useDynamicConfig: true,
    allowSignups: true,
    allowLogins: true,
    auditLogRetentionDays: 30,
  },
};

export function readProjectName(rootDir = REPO_ROOT): string {
  const pkg: unknown = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));
  const projectName =
    typeof pkg === "object" && pkg !== null && "name" in pkg && typeof pkg.name === "string" ? pkg.name.trim() : "";

  if (!projectName) {
    throw new Error('package.json must define a non-empty "name" field.');
  }

  return projectName;
}

export function resolveSecretsEnvDir(projectName = readProjectName()): string {
  const trimmed = projectName.trim();
  if (!trimmed) {
    throw new Error("Project name must be non-empty to resolve the secrets directory.");
  }

  return join(homedir(), ".esrar", trimmed);
}

export function normalizeHostname(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  const withoutScheme = trimmed.replace(/^https?:\/\//, "");
  return withoutScheme.split(/[/?#]/)[0]?.replace(/\.+$/, "") ?? "";
}

export function deriveDomainDefaults(rawDomain: string): DerivedDomainDefaults {
  const domain = normalizeHostname(rawDomain);
  const labels = domain.split(".").filter(Boolean);
  const apexDomain = labels.length >= 2 ? labels.slice(-2).join(".") : domain;
  const rawBrand = labels.length >= 2 ? (labels[labels.length - 2] ?? "app") : (labels[0] ?? "app");
  const brand =
    rawBrand
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "") || "app";
  const projectName = `${brand}-derbent`;

  return {
    domain,
    apexDomain,
    brand,
    projectName,
    workerName: projectName,
    cookieDomain: `.${apexDomain}`,
    resendDomain: `mail.${apexDomain}`,
    d1Name: `db-${projectName}`,
    kvTitle: `kv-${projectName}`,
    emailQueue: `${projectName}-email-queue`,
  };
}

export function parseDerbentConfig(raw: unknown): DerbentInstanceConfig {
  const parsed = v.safeParse(DerbentRawConfigSchema, raw);
  if (!parsed.success) {
    const details = parsed.issues
      .map((issue) => {
        const path = issue.path?.map((segment) => String(segment.key)).join(".") || "<root>";
        return `  - ${path}: ${issue.message}`;
      })
      .join("\n");
    throw new Error(`Invalid Derbent configuration:\n${details}`);
  }

  const data = parsed.output;
  return {
    appName: data.appName,
    description: data.description,
    tagline: data.tagline ?? DEFAULT_TAGLINE,
    domain: data.domain,
    cookieDomain: data.cookieDomain,
    resendDomain: data.resendDomain,
    devPort: data.devPort,
    cloudflare: {
      profile: data.cloudflare.profile,
      workerName: data.cloudflare.workerName,
      d1: {
        name: data.cloudflare.d1.name,
        id: data.cloudflare.d1.id,
      },
      kv: {
        id: data.cloudflare.kv.id,
      },
      emailQueue: data.cloudflare.emailQueue,
      rateLimitNamespace: data.cloudflare.rateLimitNamespace,
      cron: data.cloudflare.cron ?? DEFAULT_CRON,
      rateLimit: {
        limit: data.cloudflare.rateLimit?.limit ?? DEFAULT_RATE_LIMIT.limit,
        period: data.cloudflare.rateLimit?.period ?? DEFAULT_RATE_LIMIT.period,
      },
    },
    defaults: {
      useDynamicConfig: data.defaults?.useDynamicConfig ?? true,
      allowSignups: data.defaults?.allowSignups ?? true,
      allowLogins: data.defaults?.allowLogins ?? true,
      auditLogRetentionDays: data.defaults?.auditLogRetentionDays ?? 30,
    },
  };
}

export function loadDerbentConfig(rootDir = REPO_ROOT): LoadedDerbentConfig {
  const envOverride = process.env.DERBENT_CONFIG?.trim();
  const targetPath = envOverride
    ? isAbsolute(envOverride)
      ? envOverride
      : resolve(rootDir, envOverride)
    : resolve(rootDir, DEFAULT_CONFIG_FILENAME);

  if (!existsSync(targetPath)) {
    if (envOverride) {
      throw new Error(`DERBENT_CONFIG points to a file that does not exist: ${targetPath}`);
    }
    return {
      config: FALLBACK_CONFIG,
      configPath: null,
      isFallback: true,
    };
  }

  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(targetPath, "utf8"));
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to parse JSON in ${targetPath}: ${message}`, { cause: error });
  }

  return {
    config: parseDerbentConfig(raw),
    configPath: targetPath,
    isFallback: false,
  };
}

function isExampleDomain(value: string): boolean {
  const normalized = value.toLowerCase().replace(/^\./, "");
  return normalized === PLACEHOLDER_DOMAIN_SUFFIX || normalized.endsWith(`.${PLACEHOLDER_DOMAIN_SUFFIX}`);
}

export function validateDeployableConfig(loaded: LoadedDerbentConfig): readonly string[] {
  const issues: string[] = [];

  if (loaded.isFallback) {
    issues.push(`No ${DEFAULT_CONFIG_FILENAME} found. Run "pnpm cfg" first.`);
  }

  const { config } = loaded;
  if (isExampleDomain(config.domain)) {
    issues.push(`domain is still set to placeholder "${config.domain}".`);
  }
  if (isExampleDomain(config.cookieDomain)) {
    issues.push(`cookieDomain is still set to placeholder "${config.cookieDomain}".`);
  }
  if (isExampleDomain(config.resendDomain)) {
    issues.push(`resendDomain is still set to placeholder "${config.resendDomain}".`);
  }
  if (config.cloudflare.workerName === PLACEHOLDER_WORKER_NAME) {
    issues.push(`cloudflare.workerName is still set to placeholder "${PLACEHOLDER_WORKER_NAME}".`);
  }
  if (config.cloudflare.d1.id === PLACEHOLDER_D1_ID) {
    issues.push(`cloudflare.d1.id is still set to placeholder "${PLACEHOLDER_D1_ID}".`);
  }
  if (config.cloudflare.kv.id === PLACEHOLDER_KV_ID) {
    issues.push(`cloudflare.kv.id is still set to placeholder "${PLACEHOLDER_KV_ID}".`);
  }

  return issues;
}

export function assertDeployableConfig(rootDir = REPO_ROOT): LoadedDerbentConfig {
  const loaded = loadDerbentConfig(rootDir);
  const issues = validateDeployableConfig(loaded);
  if (issues.length > 0) {
    const bulletList = issues.map((issue) => `  - ${issue}`).join("\n");
    throw new Error(
      `Derbent instance configuration is not ready for remote Cloudflare operations:\n${bulletList}\n\nRun "pnpm cfg" to configure this clone.`,
    );
  }
  return loaded;
}

export function extractJsonStringField(payload: unknown, keys: readonly string[]): string | null {
  if (typeof payload !== "object" || payload === null) {
    return null;
  }

  const record = payload as Record<string, unknown>;
  for (const key of keys) {
    const direct = record[key];
    if (typeof direct === "string" && direct.trim()) {
      return direct.trim();
    }
  }

  if ("result" in record) {
    return extractJsonStringField(record.result, keys);
  }

  return null;
}
