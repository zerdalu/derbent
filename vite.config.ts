import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { defineConfig } from "vite";
import react, { reactCompilerPreset } from "@vitejs/plugin-react";
import babel from "@rolldown/plugin-babel";
import { cloudflare } from "@cloudflare/vite-plugin";
import tailwindcss from "@tailwindcss/vite";

const { name: projectName } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as {
  name?: string;
};

if (!projectName?.trim()) {
  throw new Error('package.json must define a non-empty "name" field.');
}

const envDir = join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "gib-secrets", projectName.trim());

// https://vite.dev/config/
export default defineConfig({
  envDir,
  plugins: [
    tailwindcss(),
    react(),
    babel({ presets: [reactCompilerPreset()] }),
    cloudflare({ viteEnvironment: { name: "worker" } }),
  ],
  resolve: {
    tsconfigPaths: true,
  },
  server: {
    port: 7777,
  },
  environments: {
    worker: { build: { sourcemap: true } },
  },
});
