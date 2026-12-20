import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig(({ mode }) => {
  const isDev = mode === "development";

  return {
    worker: {
      name: "derbent",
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
      domains: ["derbent.zerdalu.com"],
      triggers: [
        triggers.scheduled({
          schedule: "0 0 * * *",
        }),
        triggers.queue({
          maxBatchSize: 10,
          maxBatchTimeout: 5,
          maxRetries: 3,
          name: "derbent-email-queue",
        }),
      ],
      env: {
        ASSETS: bindings.assets(),
        APP_ENV: bindings.text(isDev ? "development" : "production"),
        LOG_LEVEL: bindings.text(isDev ? "debug" : "warn"),
        APP_NAME: bindings.text("Derbent"),
        BASE_URL: bindings.text(isDev ? "http://localhost:7777" : "https://derbent.zerdalu.com"),
        USE_DYNAMIC_CONFIG: bindings.text("true"),
        ALLOW_SIGNUPS: bindings.text("true"),
        ALLOW_LOGINS: bindings.text("true"),
        PBKDF2_ITERATIONS: bindings.text("100000"),
        AUDIT_LOG_RETENTION_DAYS: bindings.text("30"),
        COOKIE_DOMAIN: bindings.text(isDev ? "localhost" : ".zerdalu.com"),
        RESEND_DOMAIN: bindings.text("mail.zerdalu.com"),
        RESEND_API_KEY: bindings.secret(),
        DERBENT_API_KEY: bindings.secret(),
        DERBENT_ENCRYPTION_KEY: bindings.secret(),
        GITHUB_CLIENT_ID: bindings.secret(),
        GITHUB_CLIENT_SECRET: bindings.secret(),
        GOOGLE_CLIENT_ID: bindings.secret(),
        GOOGLE_CLIENT_SECRET: bindings.secret(),
        DB: bindings.d1({
          name: "db-derbent",
          id: "d9333fd0-9027-4adf-9dc3-e63cbf92b8d1",
        }),
        KV: bindings.kv({
          id: "9d246b1506f54a38ad9df1cf165eb18f",
        }),
        EMAIL_QUEUE: bindings.queue({
          name: "derbent-email-queue",
        }),
        AUTH_LIMITER: bindings.rateLimit({
          namespace: "1001",
          simple: {
            limit: 10,
            period: 60,
          },
        }),
      },
    },
  };
});
