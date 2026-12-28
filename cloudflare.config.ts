import { bindings, defineConfig, triggers } from "cf/config";
import { loadDerbentConfig } from "./tools/config.ts";

export default defineConfig(({ mode }) => {
  const isDev = mode === "development";
  const cfg = loadDerbentConfig().config;

  return {
    worker: {
      name: cfg.cloudflare.workerName,
      compatibilityDate: "2026-10-30",
      compatibilityFlags: ["nodejs_compat", "global_fetch_strictly_public"],
      entrypoint: "./worker/index.ts",
      workersDev: false,
      previewUrls: false,
      observability: {
        enabled: true,
      },
      assets: {
        htmlHandling: "auto-trailing-slash",
        notFoundHandling: "single-page-application",
        runWorkerFirst: ["/api", "/api/*", "/auth/*"],
      },
      domains: [cfg.domain],
      triggers: [
        triggers.scheduled({
          schedule: cfg.cloudflare.cron,
        }),
        triggers.queue({
          maxBatchSize: 10,
          maxBatchTimeout: 5,
          maxRetries: 3,
          name: cfg.cloudflare.emailQueue,
        }),
      ],
      env: {
        ASSETS: bindings.assets(),
        APP_ENV: bindings.text(isDev ? "development" : "production"),
        LOG_LEVEL: bindings.text(isDev ? "debug" : "warn"),
        APP_NAME: bindings.text(cfg.appName),
        BASE_URL: bindings.text(isDev ? `http://localhost:${cfg.devPort}` : `https://${cfg.domain}`),
        USE_DYNAMIC_CONFIG: bindings.text(String(cfg.defaults.useDynamicConfig)),
        ALLOW_SIGNUPS: bindings.text(String(cfg.defaults.allowSignups)),
        ALLOW_LOGINS: bindings.text(String(cfg.defaults.allowLogins)),
        PBKDF2_ITERATIONS: bindings.text("100000"),
        AUDIT_LOG_RETENTION_DAYS: bindings.text(String(cfg.defaults.auditLogRetentionDays)),
        COOKIE_DOMAIN: bindings.text(isDev ? "localhost" : cfg.cookieDomain),
        RESEND_DOMAIN: bindings.text(cfg.resendDomain),
        RESEND_API_KEY: bindings.secret(),
        DERBENT_ADMIN_API_KEY: bindings.secret(),
        DERBENT_ENCRYPTION_KEY: bindings.secret(),
        GITHUB_CLIENT_ID: bindings.secret(),
        GITHUB_CLIENT_SECRET: bindings.secret(),
        GOOGLE_CLIENT_ID: bindings.secret(),
        GOOGLE_CLIENT_SECRET: bindings.secret(),
        DB: bindings.d1({
          name: cfg.cloudflare.d1.name,
          id: cfg.cloudflare.d1.id,
        }),
        KV: bindings.kv({
          id: cfg.cloudflare.kv.id,
        }),
        EMAIL_QUEUE: bindings.queue({
          name: cfg.cloudflare.emailQueue,
        }),
        AUTH_RATE_LIMIT_PERIOD: bindings.text(String(cfg.cloudflare.rateLimit.period)),
        AUTH_LIMITER: bindings.rateLimit({
          namespace: cfg.cloudflare.rateLimitNamespace,
          simple: {
            limit: cfg.cloudflare.rateLimit.limit,
            period: cfg.cloudflare.rateLimit.period,
          },
        }),
      },
    },
  };
});
