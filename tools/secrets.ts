import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";

const SECRETS_ROOT_DIR = ".esrar";

function readPackageName(packageJsonUrl: URL): string {
  const raw: unknown = JSON.parse(readFileSync(packageJsonUrl, "utf8"));

  if (typeof raw !== "object" || raw === null || !("name" in raw) || typeof raw.name !== "string") {
    throw new Error('package.json must define a non-empty "name" field.');
  }

  const projectName = raw.name.trim();
  if (!projectName) {
    throw new Error('package.json must define a non-empty "name" field.');
  }

  return projectName;
}

export function resolveSecretsDir(packageJsonUrl: URL = new URL("../package.json", import.meta.url)): string {
  const projectName = readPackageName(packageJsonUrl);

  if (projectName.startsWith("/") || projectName.includes("\\")) {
    throw new Error(`Invalid package.json "name" for secrets directory: "${projectName}".`);
  }

  const segments = projectName.split("/");
  if (
    segments.length > 2 ||
    segments.some((segment) => segment === "" || segment === "." || segment === "..") ||
    (segments.length === 2 && (segments[0] === "@" || !segments[0]?.startsWith("@")))
  ) {
    throw new Error(`Invalid package.json "name" for secrets directory: "${projectName}".`);
  }

  const baseDir = resolve(homedir(), SECRETS_ROOT_DIR);
  const secretsDir = resolve(baseDir, join(...segments));
  const rel = relative(baseDir, secretsDir);

  if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`Resolved secrets directory escapes "~/${SECRETS_ROOT_DIR}": "${projectName}".`);
  }

  return secretsDir;
}
