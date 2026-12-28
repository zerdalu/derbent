---
name: setup-derbent
description: Guide a developer through setting up a cloned Derbent Auth Engine deployment on Cloudflare Workers (configuring derbent.config.json, provisioning or attaching D1/KV/Queues via cf CLI, bootstrapping local secrets, migrating, and deploying) or syncing a cloned deployment with upstream Derbent. Use when the user asks to set up, configure, initialize, migrate, deploy, or update a Derbent instance.
---

# Setup & Sync Derbent

Follow this procedure whenever a user wants to configure a cloned Derbent deployment or pull updates from upstream Derbent.

## Hard Rules

1. **Do NOT run interactive `pnpm cfg` in non-interactive shells.** Write `derbent.config.json` and update `package.json` `"name"` directly instead, then validate with `pnpm run deploy -- --check-only`.
2. **Never edit `cloudflare.config.ts`, `vite.config.ts`, or `index.html` for instance values.** All instance settings belong in `derbent.config.json` (plus `"name"` in `package.json`) so future `git merge upstream/gövde` syncs stay conflict-free.
3. **Never ask the user to paste real secrets into chat.** Never read or print existing `~/.esrar/*/.dev.vars` or `.prod.vars` files. Generate random local dev keys on disk (`chmod 600`) and give the user commands to upload their own production secrets.
4. **Always confirm before creating or modifying remote Cloudflare resources** (D1, KV, Queues, migrations, deployments).
5. **Account-scoped collisions:** On a shared Cloudflare account, `cloudflare.workerName`, `cloudflare.d1`, `cloudflare.kv`, `cloudflare.emailQueue`, and `cloudflare.rateLimitNamespace` (positive integer string like `"1001"`, `"1002"`) MUST each be unique per Derbent instance.

---

## Workflow A: Initial Setup of a Cloned Deployment

### Step 1: Preflight Checks

Run read-only checks first:

```bash
node -v
pnpm -v
git remote -v
```

- Requires Node.js `>= 22.18` and `pnpm`.
- If dependencies are not installed yet, run `pnpm install`.
- Check git remotes: ideally `upstream` points to the canonical Derbent repository (with push disabled via `git remote set-url --push upstream no_push`) and the user's own remote(s) (e.g. `github`, `codeberg`) point to this deployment's repository. If the cloned remote is still named `origin` and points to upstream Derbent, remind the user to rename it (`git remote rename origin upstream && git remote set-url --push upstream no_push && git remote add github <deployment-repo-url>`).

### Step 2: Interview the Developer

Ask the user concisely for the minimal inputs needed (suggest smart `<brand>-derbent` defaults once you know the domain):

1. **Public domain** (e.g. `derbent.yourdomain.com`) — from this, derive defaults:
   - `projectName` & `cloudflare.workerName`: `<brand>-derbent` (e.g. `acme-derbent`)
   - `cookieDomain`: `.<apex-domain>` (e.g. `.yourdomain.com`)
   - `resendDomain`: `mail.<apex-domain>` (e.g. `mail.yourdomain.com`)
   - `d1.name`: `db-<projectName>`
   - `kv` title: `kv-<projectName>`
   - `emailQueue`: `<projectName>-email-queue`
2. **New Cloudflare resources or existing?**
   - **New instance:** offer to create D1, KV, and Email Queue via `cf` CLI.
   - **Existing instance / migration:** ask for the existing D1 name, D1 UUID, KV namespace ID, and Email Queue name.
3. **Cloudflare CLI profile** (`--profile`, optional — only if they manage multiple Cloudflare accounts).
4. **Rate-limit namespace ID** — default `"1001"`; if another Derbent instance already runs on the same Cloudflare account, pick the next unused integer (e.g. `"1002"`).
5. **Optional overrides** — display `appName` (default `"Derbent"`), local `devPort` (default `7777`).

Do **not** ask for `RESEND_API_KEY`, OAuth secrets, `DERBENT_ADMIN_API_KEY`, or `DERBENT_ENCRYPTION_KEY` in chat.

### Step 3: Verify Cloudflare Auth & Provision Resources (If Creating New)

If creating new Cloudflare resources, first verify login (include `--profile <profile>` when configured):

```bash
pnpm exec cf auth whoami
```

If not authenticated, stop and tell the user to run `pnpm exec cf auth login` (or `cf auth login --no-browser` over SSH) in their terminal.

After getting user confirmation, create resources and capture IDs from `cf`'s JSON stdout:

```bash
pnpm exec cf -q d1 create --name <d1-name>
pnpm exec cf -q kv namespaces create --title <kv-title>
pnpm exec cf -q queues create --queue-name <email-queue>
```

- Extract `uuid` (or `id`) from the D1 response and `id` from the KV response.
- If a resource already exists, ask the user for its ID rather than failing the flow.

### Step 4: Write `derbent.config.json` and Update `package.json`

1. Update `"name"` in `package.json` to `<projectName>` (e.g. `"acme-derbent"`). Do not alter other `package.json` fields.
2. Create `derbent.config.json` at the repo root matching the Valibot schema in `tools/config.ts`:

```json
{
  "appName": "Derbent",
  "description": "Self-hosted authentication and SSO engine powered by Cloudflare Workers.",
  "domain": "derbent.yourdomain.com",
  "cookieDomain": ".yourdomain.com",
  "resendDomain": "mail.yourdomain.com",
  "devPort": 7777,
  "cloudflare": {
    "workerName": "acme-derbent",
    "d1": {
      "name": "db-acme-derbent",
      "id": "<d1-uuid>"
    },
    "kv": {
      "id": "<kv-id>"
    },
    "emailQueue": "acme-derbent-email-queue",
    "rateLimitNamespace": "1001"
  }
}
```

Include `"profile": "<cf-profile>"` inside `"cloudflare"` only if a custom `cf` profile is used.

3. Validate the config immediately:

```bash
pnpm run deploy -- --check-only
```

### Step 5: Scaffold Local Dev Secrets Safely

Without printing any secret values to stdout/chat, create `~/.esrar/<projectName>/.dev.vars` **only if it does not already exist**:

```bash
SECRETS_DIR="$HOME/.esrar/<projectName>"
mkdir -p "$HOME/.esrar" "$SECRETS_DIR"
chmod 700 "$HOME/.esrar" "$SECRETS_DIR"
if [ ! -f "$SECRETS_DIR/.dev.vars" ]; then
  umask 077
  cat > "$SECRETS_DIR/.dev.vars" <<EOF
# Local development secrets for Derbent (never reuse in production)
RESEND_API_KEY=
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
DERBENT_ADMIN_API_KEY=$(openssl rand -hex 32)
DERBENT_ENCRYPTION_KEY=$(openssl rand -hex 32)
EOF
  chmod 600 "$SECRETS_DIR/.dev.vars"
fi
```

### Step 6: Generate Types, Migrate Locally, and Verify

```bash
pnpm run cf-typegen
pnpm run db:migrate:local
pnpm test
pnpm lint
```

### Step 7: Remote Migration & Initial Production Deploy

Ask the user before mutating production, then run:

1. Apply remote D1 migrations:
   ```bash
   pnpm run db:migrate:remote
   ```
2. **Initial deploy (Worker does not exist yet):**
   - **Fresh instance (no existing encrypted D1 rows):** you may run:
     ```bash
     pnpm run deploy -- --bootstrap-secrets
     ```
     This uploads a temporary `chmod 600` secrets file (random 32-byte hex `DERBENT_ADMIN_API_KEY` and `DERBENT_ENCRYPTION_KEY`, `" "` for Resend/OAuth so OAuth buttons stay hidden) and deletes the temporary file automatically after deploy.
   - **Existing database with encrypted 2FA/settings rows:** do **not** use `--bootstrap-secrets`. Instead, instruct the user to put their real production secrets (keeping the original `DERBENT_ENCRYPTION_KEY`) in `~/.esrar/<projectName>/.prod.vars` (`chmod 600`) and run:
     ```bash
     pnpm run deploy -- --secrets-file ~/.esrar/<projectName>/.prod.vars
     ```
3. Verify the live deployment:
   ```bash
   curl -fsS https://<domain>/api/health
   ```

### Step 8: Hand Off Remaining User-Only Actions

Summarize clearly for the user:

1. **Production secrets:** If deployed with `--bootstrap-secrets`, update real secrets via `cf workers secrets bulk-edit --worker <workerName> --file <file>` or per-secret `read -rsp` + `cf workers secrets update` (full runbook in [docs/SECRETS.md](../../../docs/SECRETS.md)).
2. **OAuth callback URLs** (if enabling GitHub/Google login):
   - Dev: `http://localhost:<devPort>/auth/{github,google}/callback`
   - Prod: `https://<domain>/auth/{github,google}/callback`
3. **Commit instance config** to the deployment repo's remote (`git add package.json derbent.config.json && git commit -m "chore: configure <projectName>" && git push -u <remote> gövde`).
4. **Consuming apps:** Follow [docs/INTEGRATION.md](../../../docs/INTEGRATION.md) to bind `DERBENT_SERVICE` to `<workerName>` and register apps in D1 (`apps`).

---

## Workflow B: Syncing an Existing Clone With Upstream Derbent

When the user asks to update a cloned deployment from upstream Derbent:

1. Verify a clean working tree (`git status --short`) and confirm the `upstream` remote exists (`git remote -v`).
2. Fetch and merge upstream (default branch `gövde`):
   ```bash
   git fetch upstream
   git merge upstream/gövde
   ```
   _(Resolve any conflicts if present without reverting `derbent.config.json` or `package.json` `"name"`.)_
3. Install updated dependencies and run full verification:
   ```bash
   pnpm install
   pnpm build
   pnpm test
   pnpm lint
   ```
4. Check for unapplied remote D1 migrations before deploying:
   ```bash
   node tools/cli.ts migrate --remote --list
   ```
   If any migrations are pending, confirm with the user and run `pnpm run db:migrate:remote`.
5. Confirm with the user, deploy, and verify health:
   ```bash
   pnpm run deploy
   curl -fsS https://<domain>/api/health
   ```
