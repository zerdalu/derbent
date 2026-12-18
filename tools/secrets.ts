import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function resolveSecretsEnvDir(): string {
  const pkg: unknown = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const projectName =
    typeof pkg === "object" && pkg !== null && "name" in pkg && typeof pkg.name === "string" ? pkg.name.trim() : "";

  if (!projectName) {
    throw new Error('package.json must define a non-empty "name" field.');
  }

  return join(homedir(), ".esrar", projectName);
}
