import { defineConfig } from "vite";
import react, { reactCompilerPreset } from "@vitejs/plugin-react";
import babel from "@rolldown/plugin-babel";
import { cloudflare } from "@cloudflare/vite-plugin";
import tailwindcss from "@tailwindcss/vite";
import { derbent } from "./tools/vite-plugin.ts";

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    derbent(),
    tailwindcss(),
    react(),
    babel({ presets: [reactCompilerPreset()] }),
    cloudflare({ viteEnvironment: { name: "worker" } }),
  ],
  resolve: {
    tsconfigPaths: true,
  },
  environments: {
    worker: { build: { sourcemap: true } },
  },
});
