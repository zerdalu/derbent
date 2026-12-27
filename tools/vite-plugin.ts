import type { Plugin, UserConfig } from "vite";
import { loadDerbentConfig, resolveSecretsEnvDir } from "./config.ts";

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function derbent(): Plugin {
  const envDir = resolveSecretsEnvDir();
  const { config: cfg } = loadDerbentConfig();
  const baseUrl = `https://${cfg.domain}`;

  const htmlReplacements: Record<string, string> = {
    "%DERBENT_APP_NAME%": escapeHtmlAttr(cfg.appName),
    "%DERBENT_DESCRIPTION%": escapeHtmlAttr(cfg.description),
    "%DERBENT_BASE_URL%": escapeHtmlAttr(baseUrl),
    "%DERBENT_OG_IMAGE_ALT%": escapeHtmlAttr(`${cfg.appName} self-hosted authentication engine`),
  };

  return {
    name: "derbent",
    enforce: "pre",
    config(): UserConfig {
      return {
        envDir,
        define: {
          __DERBENT_APP_NAME__: JSON.stringify(cfg.appName),
          __DERBENT_TAGLINE__: JSON.stringify(cfg.tagline),
        },
        server: {
          port: cfg.devPort,
        },
      };
    },
    transformIndexHtml(html: string): string {
      let transformed = html;
      for (const [token, replacement] of Object.entries(htmlReplacements)) {
        transformed = transformed.replaceAll(token, replacement);
      }
      return transformed;
    },
  };
}
