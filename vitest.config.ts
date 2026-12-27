import { defineConfig, type Plugin } from "vitest/config";

const CLOUDFLARE_WORKERS_VIRTUAL_ID = "\0cloudflare:workers";

function cloudflareWorkersStubPlugin(): Plugin {
  return {
    name: "cloudflare-workers-stub",
    resolveId(source) {
      if (source === "cloudflare:workers") {
        return CLOUDFLARE_WORKERS_VIRTUAL_ID;
      }
      return null;
    },
    load(id) {
      if (id === CLOUDFLARE_WORKERS_VIRTUAL_ID) {
        return `
export class WorkerEntrypoint {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}
`;
      }
      return null;
    },
  };
}

export default defineConfig({
  plugins: [cloudflareWorkersStubPlugin()],
  resolve: {
    tsconfigPaths: true,
  },
});
