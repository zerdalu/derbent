import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { stdin, stdout } from "node:process";
import { createInterface, type Interface } from "node:readline/promises";
import {
  assertDeployableConfig,
  DEFAULT_APP_NAME,
  DEFAULT_CONFIG_FILENAME,
  DEFAULT_DESCRIPTION,
  DEFAULT_DEV_PORT,
  deriveDomainDefaults,
  extractJsonStringField,
  loadDerbentConfig,
  normalizeHostname,
  parseDerbentConfig,
  PLACEHOLDER_D1_ID,
  PLACEHOLDER_KV_ID,
  REPO_ROOT,
  resolveSecretsEnvDir,
  type DerbentInstanceConfig,
  type DerbentRawConfig,
} from "./config.ts";

const CF_SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;
const HOSTNAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;
const COOKIE_DOMAIN_RE = /^\.?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;
const POSITIVE_INT_RE = /^[1-9][0-9]*$/;

function buildCfArgs(args: readonly string[], profile?: string): string[] {
  const fullArgs = ["exec", "cf"];
  if (profile?.trim()) {
    fullArgs.push("--profile", profile.trim());
  }
  fullArgs.push(...args);
  return fullArgs;
}

function runCfInherited(args: readonly string[], profile?: string): number {
  const result = spawnSync("pnpm", buildCfArgs(args, profile), {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  if (result.error) {
    throw result.error;
  }
  return result.status ?? 1;
}

function runCfJson(args: readonly string[], profile?: string): unknown {
  const result = spawnSync("pnpm", buildCfArgs(["-q", ...args], profile), {
    cwd: REPO_ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    const stderr = result.stderr.trim();
    const stdoutText = result.stdout.trim();
    throw new Error(stderr || stdoutText || `cf ${args.join(" ")} failed with exit code ${String(result.status)}`);
  }

  const rawStdout = result.stdout.trim();
  if (!rawStdout) {
    return null;
  }

  try {
    return JSON.parse(rawStdout) as unknown;
  } catch (error: unknown) {
    throw new Error(`Expected JSON output from "cf ${args.join(" ")}", received:\n${rawStdout}`, { cause: error });
  }
}

async function ask(
  rl: Interface,
  label: string,
  defaultValue?: string,
  validate?: (value: string) => string | null,
): Promise<string> {
  const suffix = defaultValue ? ` [${defaultValue}]` : "";
  for (;;) {
    const raw = (await rl.question(`${label}${suffix}: `)).trim();
    const value = raw || defaultValue || "";
    if (!validate) {
      return value;
    }
    const err = validate(value);
    if (!err) {
      return value;
    }
    console.log(`  ! ${err}`);
  }
}

async function askYesNo(rl: Interface, label: string, defaultYes: boolean): Promise<boolean> {
  const hint = defaultYes ? "[Y/n]" : "[y/N]";
  for (;;) {
    const raw = (await rl.question(`${label} ${hint}: `)).trim().toLowerCase();
    if (!raw) {
      return defaultYes;
    }
    if (raw === "y" || raw === "yes") {
      return true;
    }
    if (raw === "n" || raw === "no") {
      return false;
    }
    console.log("  ! Please answer y or n.");
  }
}

function updatePackageJsonName(projectName: string): void {
  const pkgPath = resolve(REPO_ROOT, "package.json");
  const parsed: unknown = JSON.parse(readFileSync(pkgPath, "utf8"));
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("package.json must be a JSON object.");
  }

  const updated = { ...(parsed as Record<string, unknown>), name: projectName };
  writeFileSync(pkgPath, `${JSON.stringify(updated, null, 2)}\n`, "utf8");
}

function scaffoldLocalDevVars(projectName: string): { readonly filePath: string; readonly created: boolean } {
  const secretsDir = resolveSecretsEnvDir(projectName);
  const esrarRoot = resolve(secretsDir, "..");

  mkdirSync(esrarRoot, { recursive: true, mode: 0o700 });
  mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
  chmodSync(esrarRoot, 0o700);
  chmodSync(secretsDir, 0o700);

  const devVarsPath = join(secretsDir, ".dev.vars");
  if (existsSync(devVarsPath)) {
    return { filePath: devVarsPath, created: false };
  }

  const apiKey = randomBytes(32).toString("hex");
  const encryptionKey = randomBytes(32).toString("hex");
  const content = [
    "# Local development secrets for Derbent (never reuse in production)",
    "RESEND_API_KEY=",
    "GITHUB_CLIENT_ID=",
    "GITHUB_CLIENT_SECRET=",
    "GOOGLE_CLIENT_ID=",
    "GOOGLE_CLIENT_SECRET=",
    `DERBENT_API_KEY=${apiKey}`,
    `DERBENT_ENCRYPTION_KEY=${encryptionKey}`,
    "",
  ].join("\n");

  writeFileSync(devVarsPath, content, { encoding: "utf8", mode: 0o600 });
  chmodSync(devVarsPath, 0o600);
  return { filePath: devVarsPath, created: true };
}

function createBootstrapSecretsFile(): { readonly filePath: string; readonly cleanup: () => void } {
  const tempDir = mkdtempSync(join(tmpdir(), "derbent-secrets-"));
  chmodSync(tempDir, 0o700);
  const filePath = join(tempDir, "secrets.json");

  const payload: Record<string, string> = {
    DERBENT_API_KEY: randomBytes(32).toString("hex"),
    DERBENT_ENCRYPTION_KEY: randomBytes(32).toString("hex"),
    RESEND_API_KEY: " ",
    GITHUB_CLIENT_ID: " ",
    GITHUB_CLIENT_SECRET: " ",
    GOOGLE_CLIENT_ID: " ",
    GOOGLE_CLIENT_SECRET: " ",
  };

  writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  chmodSync(filePath, 0o600);

  return {
    filePath,
    cleanup: (): void => {
      rmSync(tempDir, { recursive: true, force: true });
    },
  };
}

function runPnpmScript(script: string): boolean {
  const result = spawnSync("pnpm", ["run", script], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  return result.status === 0;
}

async function promptExistingIds(
  rl: Interface,
  defaultD1Id: string,
  defaultKvId: string,
): Promise<{ readonly d1Id: string; readonly kvId: string }> {
  const d1Id = await ask(
    rl,
    "Cloudflare D1 database UUID",
    defaultD1Id !== PLACEHOLDER_D1_ID ? defaultD1Id : undefined,
    (val) => (val.trim() ? null : "D1 database UUID is required."),
  );
  const kvId = await ask(
    rl,
    "Cloudflare KV namespace ID",
    defaultKvId !== PLACEHOLDER_KV_ID ? defaultKvId : undefined,
    (val) => (val.trim() ? null : "KV namespace ID is required."),
  );
  return { d1Id, kvId };
}

async function provisionCloudflareResources(
  rl: Interface,
  options: {
    readonly profile?: string;
    readonly d1Name: string;
    readonly kvTitle: string;
    readonly emailQueue: string;
    readonly existingD1Id: string;
    readonly existingKvId: string;
  },
): Promise<{ readonly d1Id: string; readonly kvId: string }> {
  console.log("\nChecking Cloudflare authentication...");
  try {
    runCfJson(["auth", "whoami"], options.profile);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.log(`  ! Could not verify cf login: ${message}`);
    console.log('  ! Run "pnpm exec cf auth login" first, or enter existing resource IDs manually.\n');
    const fallbackManual = await askYesNo(rl, "Continue by entering existing IDs manually instead?", true);
    if (!fallbackManual) {
      throw new Error("Aborted before creating Cloudflare resources.", { cause: error });
    }
    return promptExistingIds(rl, options.existingD1Id, options.existingKvId);
  }

  let d1Id = options.existingD1Id;
  console.log(`Creating D1 database "${options.d1Name}"...`);
  try {
    const d1Result = runCfJson(["d1", "create", "--name", options.d1Name], options.profile);
    const createdD1Id = extractJsonStringField(d1Result, ["uuid", "id"]);
    if (!createdD1Id) {
      throw new Error(`Could not find D1 UUID in cf output: ${JSON.stringify(d1Result)}`);
    }
    d1Id = createdD1Id;
    console.log(`  ✓ Created D1 database (${d1Id})`);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.log(`  ! Failed to create D1 database: ${message}`);
    d1Id = await ask(rl, "Enter existing D1 database UUID", d1Id, (val) =>
      val.trim() ? null : "D1 database UUID is required.",
    );
  }

  let kvId = options.existingKvId;
  console.log(`Creating KV namespace "${options.kvTitle}"...`);
  try {
    const kvResult = runCfJson(["kv", "namespaces", "create", "--title", options.kvTitle], options.profile);
    const createdKvId = extractJsonStringField(kvResult, ["id"]);
    if (!createdKvId) {
      throw new Error(`Could not find KV namespace ID in cf output: ${JSON.stringify(kvResult)}`);
    }
    kvId = createdKvId;
    console.log(`  ✓ Created KV namespace (${kvId})`);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.log(`  ! Failed to create KV namespace: ${message}`);
    kvId = await ask(rl, "Enter existing KV namespace ID", kvId, (val) =>
      val.trim() ? null : "KV namespace ID is required.",
    );
  }

  console.log(`Creating Email Queue "${options.emailQueue}"...`);
  try {
    runCfJson(["queues", "create", "--queue-name", options.emailQueue], options.profile);
    console.log(`  ✓ Created Queue (${options.emailQueue})`);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.log(`  ! Could not create Queue (if it already exists, you can ignore this): ${message}`);
  }

  return { d1Id, kvId };
}

function loadExistingInstanceConfig(): DerbentInstanceConfig | null {
  const loaded = loadDerbentConfig(REPO_ROOT);
  return loaded.isFallback ? null : loaded.config;
}

async function runInit(): Promise<void> {
  const rl = createInterface({ input: stdin, output: stdout });

  try {
    console.log("\nDerbent Instance Initializer");
    console.log("============================\n");

    let existing: DerbentInstanceConfig | null = null;
    try {
      existing = loadExistingInstanceConfig();
    } catch {
      existing = null;
    }

    if (existing) {
      console.log(`Found existing ${DEFAULT_CONFIG_FILENAME} (${existing.domain}).`);
      const proceed = await askYesNo(rl, "Reconfigure and overwrite it?", false);
      if (!proceed) {
        console.log("Aborted.");
        return;
      }
      console.log("");
    }

    const rawDomain = await ask(rl, "Public domain (e.g. derbent.yourdomain.com)", existing?.domain, (val) => {
      const normalized = normalizeHostname(val);
      return HOSTNAME_RE.test(normalized) ? null : "Enter a valid hostname like derbent.yourdomain.com.";
    });
    const derived = deriveDomainDefaults(rawDomain);

    const projectName = await ask(
      rl,
      'Project name (written to package.json "name")',
      existing?.cloudflare.workerName ?? derived.projectName,
      (val) => (CF_SLUG_RE.test(val) ? null : "Use lowercase letters, digits, and hyphens (e.g. acme-derbent)."),
    );

    const workerName = await ask(rl, "Cloudflare Worker name", projectName, (val) =>
      CF_SLUG_RE.test(val) ? null : "Use lowercase letters, digits, and hyphens (e.g. acme-derbent).",
    );

    const profile = (
      await ask(rl, "Cloudflare CLI profile (optional, press Enter for default)", existing?.cloudflare.profile ?? "")
    ).trim();

    const cookieDomain = await ask(
      rl,
      "Production SSO cookie domain",
      existing?.cookieDomain ?? derived.cookieDomain,
      (val) => (COOKIE_DOMAIN_RE.test(val) ? null : "Enter a valid cookie domain like .yourdomain.com."),
    );

    const resendDomain = await ask(rl, "Resend sending domain", existing?.resendDomain ?? derived.resendDomain, (val) =>
      HOSTNAME_RE.test(normalizeHostname(val)) ? null : "Enter a valid hostname like mail.yourdomain.com.",
    );

    const appName = await ask(rl, "App display name", existing?.appName ?? DEFAULT_APP_NAME, (val) =>
      val.trim() ? null : "App name must not be empty.",
    );

    const description = await ask(rl, "Meta/OG description", existing?.description ?? DEFAULT_DESCRIPTION, (val) =>
      val.trim() ? null : "Description must not be empty.",
    );

    const devPortRaw = await ask(rl, "Local dev port", String(existing?.devPort ?? DEFAULT_DEV_PORT), (val) => {
      const parsed = Number.parseInt(val, 10);
      if (!POSITIVE_INT_RE.test(val) || parsed < 1 || parsed > 65535) {
        return "Enter a valid port number between 1 and 65535.";
      }
      return null;
    });
    const devPort = Number.parseInt(devPortRaw, 10);

    const rateLimitNamespace = await ask(
      rl,
      "Rate-limit namespace ID (unique integer per CF account, e.g. 1001, 1002)",
      existing?.cloudflare.rateLimitNamespace ?? "1001",
      (val) => (POSITIVE_INT_RE.test(val) ? null : "Enter a positive integer string like 1001 or 1002."),
    );

    const d1Name = await ask(
      rl,
      "Cloudflare D1 database name",
      existing?.cloudflare.d1.name ?? `db-${projectName}`,
      (val) => (val.trim() ? null : "D1 database name is required."),
    );

    const emailQueue = await ask(
      rl,
      "Cloudflare Email Queue name",
      existing?.cloudflare.emailQueue ?? `${projectName}-email-queue`,
      (val) => (CF_SLUG_RE.test(val) ? null : "Use lowercase letters, digits, and hyphens."),
    );

    console.log("");
    const shouldProvision = await askYesNo(
      rl,
      "Create D1 database, KV namespace, and Email Queue in Cloudflare now?",
      false,
    );

    let d1Id: string;
    let kvId: string;
    if (shouldProvision) {
      const kvTitle = await ask(rl, "Cloudflare KV namespace title", `kv-${projectName}`, (val) =>
        val.trim() ? null : "KV namespace title is required.",
      );
      const provisioned = await provisionCloudflareResources(rl, {
        profile: profile || undefined,
        d1Name,
        kvTitle,
        emailQueue,
        existingD1Id: existing?.cloudflare.d1.id ?? PLACEHOLDER_D1_ID,
        existingKvId: existing?.cloudflare.kv.id ?? PLACEHOLDER_KV_ID,
      });
      d1Id = provisioned.d1Id;
      kvId = provisioned.kvId;
    } else {
      const ids = await promptExistingIds(
        rl,
        existing?.cloudflare.d1.id ?? PLACEHOLDER_D1_ID,
        existing?.cloudflare.kv.id ?? PLACEHOLDER_KV_ID,
      );
      d1Id = ids.d1Id;
      kvId = ids.kvId;
    }

    const rawConfig: DerbentRawConfig = {
      appName,
      description,
      domain: derived.domain,
      cookieDomain,
      resendDomain: normalizeHostname(resendDomain),
      devPort,
      cloudflare: {
        ...(profile ? { profile } : {}),
        workerName,
        d1: {
          name: d1Name,
          id: d1Id,
        },
        kv: {
          id: kvId,
        },
        emailQueue,
        rateLimitNamespace,
      },
    };

    parseDerbentConfig(rawConfig);

    const configPath = resolve(REPO_ROOT, DEFAULT_CONFIG_FILENAME);
    writeFileSync(configPath, `${JSON.stringify(rawConfig, null, 2)}\n`, "utf8");
    updatePackageJsonName(projectName);

    console.log(`\n✓ Wrote ${DEFAULT_CONFIG_FILENAME}`);
    console.log(`✓ Updated package.json name to "${projectName}"`);

    const seedExamplePath = resolve(REPO_ROOT, "db/seed-apps.example.sql");
    const seedPath = resolve(REPO_ROOT, "db/seed-apps.sql");
    if (!existsSync(seedPath) && existsSync(seedExamplePath)) {
      const createSeed = await askYesNo(rl, "Create starter db/seed-apps.sql from example?", false);
      if (createSeed) {
        copyFileSync(seedExamplePath, seedPath);
        console.log("✓ Created db/seed-apps.sql (customize it for your connected apps)");
      }
    }

    const secrets = scaffoldLocalDevVars(projectName);
    if (secrets.created) {
      console.log(`✓ Created local secrets file ${secrets.filePath} (with fresh local keys)`);
    } else {
      console.log(`• Kept existing local secrets file ${secrets.filePath}`);
    }

    console.log("");
    const runBootstrap = await askYesNo(rl, "Run cf-typegen and apply local D1 migrations now?", true);
    if (runBootstrap) {
      runPnpmScript("cf-typegen");
      runPnpmScript("db:migrate:local");
    }

    const runInitialDeploy = await askYesNo(
      rl,
      "Run initial production deploy with temporary bootstrap secrets now? (Skip if reusing an existing DB with encrypted data)",
      false,
    );
    const deployedWithBootstrap = runInitialDeploy && runDeploy(["--bootstrap-secrets"]) === 0;

    const profileFlag = profile ? ` --profile ${profile}` : "";
    console.log("\nNext steps:");
    console.log(`  1. Fill in Resend/OAuth local dev keys (if needed) in ${secrets.filePath}`);
    console.log("  2. Configure OAuth callback URLs:");
    console.log(`       Dev:  http://localhost:${devPort}/auth/{github,google}/callback`);
    console.log(`       Prod: https://${derived.domain}/auth/{github,google}/callback`);
    if (deployedWithBootstrap) {
      console.log("  3. Replace the temporary bootstrap secrets with your real production secrets:");
      console.log(
        `       pnpm exec cf${profileFlag} workers secrets bulk-edit --worker ${workerName} --secrets @<file>`,
      );
      console.log("  4. Apply remote D1 migrations:");
      console.log("       pnpm run db:migrate:remote\n");
    } else {
      console.log("  3. Apply remote D1 migrations:");
      console.log("       pnpm run db:migrate:remote");
      console.log("  4. First deploy (Worker does not exist yet — supply secrets via --secrets-file or bootstrap):");
      console.log(`       pnpm run deploy -- --secrets-file ~/.esrar/${projectName}/.prod.vars`);
      console.log("     Or bootstrap with temporary secrets and update them right after:");
      console.log("       pnpm run deploy -- --bootstrap-secrets");
      console.log(
        `       pnpm exec cf${profileFlag} workers secrets bulk-edit --worker ${workerName} --secrets @<file>\n`,
      );
    }
  } finally {
    rl.close();
  }
}

function runMigrate(args: readonly string[]): number {
  const isLocal = args.includes("--local");
  const isList = args.includes("--list");
  const passthroughArgs = args.filter((arg) => arg !== "--local" && arg !== "--remote" && arg !== "--list");

  const loaded = isLocal ? loadDerbentConfig() : assertDeployableConfig();
  const { d1, profile } = loaded.config.cloudflare;

  const cfArgs = ["d1", "migrations", isList ? "list" : "apply", d1.id];
  if (isLocal) {
    cfArgs.push("--local");
  }
  cfArgs.push(...passthroughArgs);

  return runCfInherited(cfArgs, profile);
}

function runDeploy(args: readonly string[]): number {
  const checkOnly = args.includes("--check-only");
  const bootstrapSecrets = args.includes("--bootstrap-secrets");
  const hasExplicitSecretsFile = args.some((arg) => arg === "--secrets-file" || arg.startsWith("--secrets-file="));
  const passthroughArgs = args.filter((arg) => arg !== "--check-only" && arg !== "--bootstrap-secrets");

  if (bootstrapSecrets && hasExplicitSecretsFile) {
    throw new Error("Cannot combine --bootstrap-secrets with --secrets-file.");
  }

  const loaded = assertDeployableConfig();
  if (checkOnly) {
    return 0;
  }

  if (!runPnpmScript("cf-typegen")) {
    return 1;
  }

  const tscResult = spawnSync("pnpm", ["exec", "tsc", "-b"], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  if (tscResult.error) {
    throw tscResult.error;
  }
  if (tscResult.status !== 0) {
    return tscResult.status ?? 1;
  }

  if (!bootstrapSecrets) {
    return runCfInherited(["deploy", ...passthroughArgs], loaded.config.cloudflare.profile);
  }

  const tempSecrets = createBootstrapSecretsFile();
  try {
    console.log("Deploying with temporary bootstrap secrets (random API/encryption keys, OAuth/Resend unset)...");
    const status = runCfInherited(
      ["deploy", "--secrets-file", tempSecrets.filePath, ...passthroughArgs],
      loaded.config.cloudflare.profile,
    );
    if (status === 0) {
      const { workerName, profile } = loaded.config.cloudflare;
      const profileFlag = profile ? ` --profile ${profile}` : "";
      console.log(
        `\n✓ Initial deploy succeeded and temporary secrets file was deleted.\n` +
          `  Set your real production secrets next (keep your original DERBENT_ENCRYPTION_KEY if attaching an existing DB):\n` +
          `    pnpm exec cf${profileFlag} workers secrets bulk-edit --worker ${workerName} --secrets @<file>\n`,
      );
    }
    return status;
  } finally {
    tempSecrets.cleanup();
  }
}

const [command, ...restArgs] = process.argv.slice(2);

try {
  switch (command) {
    case "cfg":
      await runInit();
      break;
    case "migrate":
      process.exit(runMigrate(restArgs));
    case "deploy":
      process.exit(runDeploy(restArgs));
    default:
      console.error("Usage: node tools/cli.ts <cfg|migrate|deploy> [options]");
      process.exit(1);
  }
} catch (error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`\nError: ${message}\n`);
  process.exit(1);
}
