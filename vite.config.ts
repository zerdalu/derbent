import { defineConfig } from "vite";
import react, { reactCompilerPreset } from "@vitejs/plugin-react";
import babel from "@rolldown/plugin-babel";
import { cloudflare } from "@cloudflare/vite-plugin";
import tailwindcss from "@tailwindcss/vite";
import { resolveSecretsEnvDir } from "./tools/secrets.ts";

const envDir = resolveSecretsEnvDir();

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
