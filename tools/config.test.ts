import { describe, expect, it } from "vitest";
import {
  DEFAULT_CRON,
  DEFAULT_RATE_LIMIT,
  DEFAULT_TAGLINE,
  deriveDomainDefaults,
  extractJsonStringField,
  loadDerbentConfig,
  normalizeHostname,
  parseDerbentConfig,
  PLACEHOLDER_D1_ID,
  PLACEHOLDER_KV_ID,
  PLACEHOLDER_WORKER_NAME,
  validateDeployableConfig,
} from "./config.ts";

describe("Derbent template configuration", () => {
  it("normalizes hostnames and derives <brand>-derbent defaults from domains", () => {
    expect(normalizeHostname("https://Derbent.Acme.App/login?next=/")).toBe("derbent.acme.app");

    const acme = deriveDomainDefaults("derbent.acme.app");
    expect(acme).toEqual({
      domain: "derbent.acme.app",
      apexDomain: "acme.app",
      brand: "acme",
      projectName: "acme-derbent",
      workerName: "acme-derbent",
      cookieDomain: ".acme.app",
      resendDomain: "mail.acme.app",
      d1Name: "db-acme-derbent",
      kvTitle: "kv-acme-derbent",
      emailQueue: "acme-derbent-email-queue",
    });

    const apexOnly = deriveDomainDefaults("acme.app");
    expect(apexOnly.projectName).toBe("acme-derbent");
    expect(apexOnly.cookieDomain).toBe(".acme.app");
    expect(apexOnly.resendDomain).toBe("mail.acme.app");
  });

  it("parses valid config and populates optional defaults", () => {
    const parsed = parseDerbentConfig({
      appName: "Derbent",
      description: "Auth engine",
      domain: "derbent.acme.app",
      cookieDomain: ".acme.app",
      resendDomain: "mail.acme.app",
      devPort: 7778,
      cloudflare: {
        workerName: "acme-derbent",
        d1: { name: "db-acme-derbent", id: "11111111-1111-1111-1111-111111111111" },
        kv: { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
        emailQueue: "acme-derbent-email-queue",
        rateLimitNamespace: "1002",
      },
    });

    expect(parsed.tagline).toBe(DEFAULT_TAGLINE);
    expect(parsed.cloudflare.cron).toBe(DEFAULT_CRON);
    expect(parsed.cloudflare.rateLimit).toEqual(DEFAULT_RATE_LIMIT);
    expect(DEFAULT_RATE_LIMIT).toEqual({ limit: 20, period: 60 });
    expect(parsed.defaults).toEqual({
      useDynamicConfig: true,
      allowSignups: true,
      allowLogins: true,
      auditLogRetentionDays: 30,
    });
  });

  it("rejects invalid rate limit periods and malformed hostnames", () => {
    expect(() =>
      parseDerbentConfig({
        appName: "Derbent",
        description: "Auth engine",
        domain: "https://derbent.acme.app",
        cookieDomain: ".acme.app",
        resendDomain: "mail.acme.app",
        devPort: 7777,
        cloudflare: {
          workerName: "acme-derbent",
          d1: { name: "db-acme-derbent", id: "11111111-1111-1111-1111-111111111111" },
          kv: { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
          emailQueue: "acme-derbent-email-queue",
          rateLimitNamespace: "1002",
        },
      }),
    ).toThrow(/Invalid Derbent configuration/);

    expect(() =>
      parseDerbentConfig({
        appName: "Derbent",
        description: "Auth engine",
        domain: "derbent.acme.app",
        cookieDomain: ".acme.app",
        resendDomain: "mail.acme.app",
        devPort: 7777,
        cloudflare: {
          workerName: "acme-derbent",
          d1: { name: "db-acme-derbent", id: "11111111-1111-1111-1111-111111111111" },
          kv: { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
          emailQueue: "acme-derbent-email-queue",
          rateLimitNamespace: "1002",
          rateLimit: { limit: 10, period: 30 },
        },
      }),
    ).toThrow(/Invalid Derbent configuration/);
  });

  it("blocks remote deployment when falling back to example config or placeholders", () => {
    const exampleLoaded = loadDerbentConfig();
    if (exampleLoaded.isFallback) {
      const issues = validateDeployableConfig(exampleLoaded);
      expect(issues.length).toBeGreaterThan(0);
    }

    const placeholderIssues = validateDeployableConfig({
      configPath: "/tmp/derbent.config.json",
      isFallback: false,
      config: parseDerbentConfig({
        appName: "Derbent",
        description: "Auth engine",
        domain: "derbent.example.com",
        cookieDomain: ".example.com",
        resendDomain: "mail.example.com",
        devPort: 7777,
        cloudflare: {
          workerName: PLACEHOLDER_WORKER_NAME,
          d1: { name: "db-example-derbent", id: PLACEHOLDER_D1_ID },
          kv: { id: PLACEHOLDER_KV_ID },
          emailQueue: "example-derbent-email-queue",
          rateLimitNamespace: "1001",
        },
      }),
    });
    expect(placeholderIssues).toHaveLength(6);

    const readyIssues = validateDeployableConfig({
      configPath: "/tmp/derbent.config.json",
      isFallback: false,
      config: parseDerbentConfig({
        appName: "Derbent",
        description: "Auth engine",
        domain: "derbent.acme.app",
        cookieDomain: ".acme.app",
        resendDomain: "mail.acme.app",
        devPort: 7777,
        cloudflare: {
          workerName: "acme-derbent",
          d1: { name: "db-acme-derbent", id: "11111111-1111-1111-1111-111111111111" },
          kv: { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
          emailQueue: "acme-derbent-email-queue",
          rateLimitNamespace: "1002",
        },
      }),
    });
    expect(readyIssues).toEqual([]);
  });

  it("extracts IDs from both flat and nested cf JSON responses", () => {
    expect(extractJsonStringField({ uuid: "db-123" }, ["uuid", "id"])).toBe("db-123");
    expect(extractJsonStringField({ result: { id: "kv-456" } }, ["uuid", "id"])).toBe("kv-456");
    expect(extractJsonStringField({ result: {} }, ["uuid", "id"])).toBeNull();
  });
});
