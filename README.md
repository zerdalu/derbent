# Derbent Auth Engine

Self-hosted authentication and SSO engine for Cloudflare Workers, powered by React, Hono, D1, KV, and Worker RPC.

- Cross-subdomain SSO with email/password, Magic Link, GitHub OAuth, Google OAuth, and TOTP 2FA
- Opaque KV sessions (no JWTs), User-Agent hijack checks, HKDF AES-GCM at-rest encryption, and hardened CSP/HSTS headers
- Pure Cloudflare Worker RPC (`verifySession`, `logoutSession`, and Service-Binding-only `adminFetch`)
- Audit logging with scheduled retention pruning and async Resend email delivery via Cloudflare Queues

```text
Browser / SPA (React + Base UI)
  │
  ▼
Derbent Worker (/api/auth/*, /auth/*) ──► D1 (users, apps, settings, audit_logs, auth_tokens, auth_counters, oauth_identities)
  ▲                                    ├── KV (sessions, token versions, apps cache, encrypted config cache)
  │                                    ├── Rate Limiting (AUTH_LIMITER)
  │                                    └── Queue (<email-queue> ──► Resend)
Worker RPC / Service Binding (WorkerEntrypoint)
  ├── Consuming App Worker ──► verifySession / logoutSession (+ optional Cloudflare Cache API)
  └── Admin Dashboard Worker ──► adminFetch (/api/admin/* — hidden from public internet)
```

---

## Quick Start

> [!TIP]
> **Using an AI coding agent?** Clone the repo, open it in your editor, and ask your agent to _"set up Derbent for `derbent.yourdomain.com`"_ — [AGENTS.md](./AGENTS.md) and [.agents/skills/setup-derbent/SKILL.md](./.agents/skills/setup-derbent/SKILL.md) guide the agent through provisioning, config, migrations, and deploy safely.

> [!IMPORTANT]
> Clone directly instead of using GitHub's "Use this template" button so each deployment shares git history with upstream Derbent and can pull updates cleanly.

```bash
git clone git@github.com:zerdalu/derbent.git acme-derbent
cd acme-derbent
git remote rename origin upstream
git remote add origin git@github.com:<your-org>/acme-derbent.git
pnpm install
pnpm cfg
```

`pnpm cfg` writes `derbent.config.json` (single source of truth for `cloudflare.config.ts`, `vite.config.ts`, `index.html`, and `tools/cli.ts`), updates `package.json` `"name"`, optionally creates D1 / KV / Queue resources via `cf`, scaffolds `~/.esrar/<project-name>/.dev.vars`, and runs local D1 migrations.

_(You can also point to an external config file via `DERBENT_CONFIG=/path/to/config.json`.)_

## Commands

| Command                      | Description                                                                                                      |
| :--------------------------- | :--------------------------------------------------------------------------------------------------------------- |
| `pnpm cfg`                   | Interactive instance setup (`derbent.config.json`, CF resources, `.dev.vars`)                                    |
| `pnpm dev`                   | Start local Vite + Cloudflare dev server (port from `derbent.config.json`, `7777`)                               |
| `pnpm build`                 | Run `cf-typegen`, `tsc -b`, and `cf build`                                                                       |
| `pnpm test`                  | Run Vitest suite                                                                                                 |
| `pnpm lint`                  | Run Oxlint (type-aware)                                                                                          |
| `pnpm fmt:check`             | Check formatting with Oxfmt                                                                                      |
| `pnpm run db:migrate:local`  | Apply D1 migrations locally                                                                                      |
| `pnpm run db:migrate:remote` | Apply D1 migrations remotely (guards against placeholder config)                                                 |
| `pnpm run deploy`            | Validate config, typecheck, and deploy (`-- --secrets-file <path>` or `-- --bootstrap-secrets` for first deploy) |

## Keeping Cloned Deployments Updated

Because instance settings live only in `derbent.config.json` (untracked in upstream) and `package.json` `"name"`, syncing upstream changes is conflict-free:

```bash
git fetch upstream
git merge upstream/gövde
pnpm install
pnpm test
pnpm run db:migrate:remote
pnpm run deploy
```

## Project Structure

- `shared/` — Valibot schemas, API contracts, and SVG sanitizer
- `worker/` — `DerbentWorker` (`WorkerEntrypoint`), Hono routes, services, repositories, and middleware
- `src/` — React 19 SPA pages, router, API client, QR generator, and theme store
- `ui/` — Base UI + Tailwind CSS v4 design system primitives
- `migrations/` — D1 SQL schema migrations (`0001_init.sql`)
- `db/` — Database reset and starter seed scripts (`reset.sql`, `seed-apps.example.sql`)
- `tools/` — Instance config/secrets loader (`config.ts`), Vite plugin (`vite-plugin.ts`), and CLI (`cli.ts`)

## Documentation

- [docs/SECRETS.md](./docs/SECRETS.md) — Environment bindings, local `.dev.vars` (`~/.esrar`), OAuth callbacks, production secrets, and key rotation
- [docs/INTEGRATION.md](./docs/INTEGRATION.md) — Integrating consuming Cloudflare Workers via Service Bindings & Worker RPC (`verifySession`, `logoutSession`, `adminFetch`)
- [docs/ADMIN.md](./docs/ADMIN.md) — Internal Admin API (`/api/admin/*`) reference
- [docs/API.md](./docs/API.md) — Public Auth & OAuth endpoints (`/api/auth/*`, `/auth/*`) and security architecture notes

## Library Stack

React · Base UI · Tailwind CSS · cn · Phosphor Icons · Zustand · Valibot · Hono · Cloudflare CLI (`cf`) · Vite · Oxlint · Oxfmt · Vitest · Babel + React Compiler · TypeScript
