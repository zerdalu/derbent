# AGENTS.md

Repository guidance for AI coding agents working on Derbent (upstream or a cloned deployment).

## Core Invariants

1. **Use the Cloudflare `cf` CLI, never `wrangler`.** This project uses typed `cloudflare.config.ts` with `cf`.
2. **Keep instance config isolated in `derbent.config.json`.** Never hardcode deployment domains, D1/KV IDs, queue names, or rate-limit namespaces into `cloudflare.config.ts`, `vite.config.ts`, `index.html`, or `src/` — doing so causes merge conflicts when syncing cloned deployments from upstream.
3. **Never touch or request real secrets in chat.** Local secrets live outside the repo at `~/.esrar/<package.json name>/.dev.vars`. Never ask the user to paste API keys, OAuth secrets, or encryption keys into chat, never print existing secret files, and never write secrets inside the repository.
4. **Never break `DERBENT_ENCRYPTION_KEY` on existing databases.** Replacing it without a key ring (`NEW_KEY,OLD_KEY`) locks out 2FA users and breaks encrypted D1 settings. See [docs/SECRETS.md](./docs/SECRETS.md).
5. **Respect UI boundaries.** Only `ui/` may import `@base-ui/react`; `src/` must import components from `@ui/...` (enforced by Oxlint).

## Skills & Documentation Map

- **Set up a new clone, migrate an existing deployment, or sync updates from upstream:** Read and follow [.agents/skills/setup-derbent/SKILL.md](./.agents/skills/setup-derbent/SKILL.md).
- **Local `.dev.vars`, production secrets & key rotation:** [docs/SECRETS.md](./docs/SECRETS.md)
- **Integrate a consuming Cloudflare Worker (Service Bindings & RPC):** [docs/INTEGRATION.md](./docs/INTEGRATION.md)
- **Build or call the Admin Dashboard API (`/api/admin/*`):** [docs/ADMIN.md](./docs/ADMIN.md)
- **Public Auth API (`/api/auth/*`, `/auth/*`) & security architecture:** [docs/API.md](./docs/API.md)

## Verification Commands

Before finishing code changes, run:

```bash
pnpm build
pnpm test
pnpm lint
pnpm fmt:check
```
