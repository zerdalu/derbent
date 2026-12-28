# Secrets, Environment & Key Rotation

Derbent keeps local development secrets **outside the repository** so editors, AI agents, and accidental git operations cannot read them from the workspace, while `pnpm dev` (`cf dev` / Vite) still loads them automatically.

---

## 1. Non-Secret Environment Bindings

Non-secret environment bindings (`APP_ENV`, `LOG_LEVEL`, `BASE_URL`, `COOKIE_DOMAIN`, `RESEND_DOMAIN`, `APP_NAME`, D1, KV, Email Queue, and `AUTH_LIMITER`) are read from `derbent.config.json` by `cloudflare.config.ts` and switch automatically between development and production via `mode` (`cf dev` runs in `"development"` mode; `cf build` / `cf deploy` run in `"production"` mode).

Operational notes:

- **OAuth Callback URLs:** Configure GitHub and Google OAuth apps with `/auth/github/callback` and `/auth/google/callback` (e.g., `http://localhost:7777/auth/github/callback` locally and `https://derbent.example.com/auth/github/callback` in production).
- **PBKDF2 Limit:** `PBKDF2_ITERATIONS` is pinned to `100000` (the Cloudflare Workers Web Crypto maximum).
- **Dynamic Apps & Settings:** Applications are stored in the D1 `apps` table, cached in KV (`derbent_apps_cache`), and managed via `/api/admin/apps` (including `show_on_dashboard` to hide internal apps from `/`). Global `ALLOW_SIGNUPS` and `ALLOW_LOGINS` toggles and other dynamic settings require `USE_DYNAMIC_CONFIG=true`; `APP_ENV` is deploy-time only and cannot be changed at runtime.

---

## 2. Local Development Secrets (`.dev.vars`)

`vite.config.ts` uses `resolveSecretsEnvDir()` in `tools/config.ts` to read `"name"` from `package.json` and point Vite's `envDir` to:

```text
~/.esrar/<project-name>/.dev.vars
```

Running `pnpm cfg` creates this directory (`chmod 700`) and file (`chmod 600`) automatically with freshly generated local `DERBENT_ADMIN_API_KEY` and `DERBENT_ENCRYPTION_KEY` values.

To create or update it manually:

```bash
SECRETS_DIR="$HOME/.esrar/<project-name>"
mkdir -p "$SECRETS_DIR"
chmod 700 "$HOME/.esrar" "$SECRETS_DIR"
touch "$SECRETS_DIR/.dev.vars"
chmod 600 "$SECRETS_DIR/.dev.vars"
```

Add your local values to `$SECRETS_DIR/.dev.vars`:

```env
RESEND_API_KEY=re_your_api_key_here
GITHUB_CLIENT_ID=your_github_client_id
GITHUB_CLIENT_SECRET=your_github_client_secret
GOOGLE_CLIENT_ID=your_google_client_id
GOOGLE_CLIENT_SECRET=your_google_client_secret
DERBENT_ADMIN_API_KEY=your_generated_admin_bearer_secret
DERBENT_ENCRYPTION_KEY=your_generated_encryption_secret
```

Generate separate 32-byte secrets for `DERBENT_ADMIN_API_KEY` and `DERBENT_ENCRYPTION_KEY`:

```bash
openssl rand -hex 32
openssl rand -hex 32
```

- `.dev.vars*` remains in `.gitignore` and Zed's `private_files` as a fallback safety net.
- Changes to `.dev.vars` automatically trigger a Vite dev server restart.
- Never put secrets in `VITE_*` variables — anything prefixed with `VITE_` is embedded in the browser bundle.

---

## 3. Production Secrets & Key Rotation

Production secrets are managed with the Cloudflare CLI (`cf workers secrets`). Secrets persist across `pnpm run deploy`, so they only need to be set once and whenever they are rotated.

### Initial Deployment (Brand-New Worker)

When deploying a Worker for the first time, `cf deploy` requires all declared `bindings.secret()` values to be supplied via `--secrets-file` because the Worker does not exist yet:

```bash
# Recommended (especially when attaching an existing DB with encrypted data):
pnpm run deploy -- --secrets-file ~/.esrar/<project-name>/.prod.vars

# Or bootstrap with temporary secrets (random API/encryption keys, OAuth/Resend unset; temp file is auto-deleted):
pnpm run deploy -- --bootstrap-secrets
```

After the first deploy, plain `pnpm run deploy` inherits existing secrets automatically, and you can update secrets with `cf workers secrets bulk-edit` below.

| Secret                   | Purpose                                                                                    | Safe to rotate anytime?                                   |
| ------------------------ | ------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| `DERBENT_ADMIN_API_KEY`  | Bearer authentication for `/api/admin/*` (Service Binding calls from the dashboard Worker) | Yes — update the dashboard Worker's copy at the same time |
| `DERBENT_ENCRYPTION_KEY` | HKDF-SHA256 → AES-256-GCM encryption of TOTP secrets, secret settings, and KV config cache | Only with a key ring if encrypted data already exists     |

> [!WARNING]
> Replacing `DERBENT_ENCRYPTION_KEY` outright makes existing encrypted TOTP secrets and secret settings undecryptable (2FA users would be locked out). Always run step 1 first.

### Step 1: Check for existing encrypted data

```bash
pnpm exec cf d1 query <d1-database-id> \
  --sql "SELECT COUNT(*) AS totp FROM users WHERE two_factor_secret IS NOT NULL; SELECT COUNT(*) AS secrets FROM settings WHERE is_secret = 1 AND value IS NOT NULL"
```

- **Both counts are `0`:** set `DERBENT_ENCRYPTION_KEY` to the new key alone.
- **Either count is non-zero:** set `DERBENT_ENCRYPTION_KEY` to a key ring `NEW_KEY,OLD_KEY`. New writes encrypt with the first key; reads try each key in order. Records written before the API/encryption key split were encrypted with the legacy `DERBENT_API_KEY`, so use that value as `OLD_KEY` for them.

The encrypted KV config cache (`derbent_config_cache`) needs no action: if it cannot be decrypted with the new key, it is rebuilt from D1 automatically.

### Step 2: Generate and upload new secrets

Write the secrets to a private temporary file so values never appear in shell history or the process list, then apply them in a single Worker version with `bulk-edit --file`:

```bash
NEW_API_KEY="$(openssl rand -hex 32)"
NEW_ENC_KEY="$(openssl rand -hex 32)"
# Key ring only if step 1 found encrypted data: NEW_ENC_KEY="$NEW_ENC_KEY,<old key>"

SECRETS_FILE="$(mktemp)"
chmod 600 "$SECRETS_FILE"
cat > "$SECRETS_FILE" <<EOF
{
  "secrets": {
    "DERBENT_ADMIN_API_KEY":  { "type": "secret_text", "text": "$NEW_API_KEY" },
    "DERBENT_ENCRYPTION_KEY": { "type": "secret_text", "text": "$NEW_ENC_KEY" }
  }
}
EOF

pnpm exec cf workers secrets bulk-edit --worker <worker-name> --file "$SECRETS_FILE" --dry-run
pnpm exec cf workers secrets bulk-edit --worker <worker-name> --file "$SECRETS_FILE"
```

Keep `$NEW_API_KEY` available for step 3, then remove the file and verify:

```bash
shred -u "$SECRETS_FILE"
pnpm exec cf workers secrets list --worker <worker-name>
```

To update a single secret without saving it to shell history (rejects empty input and prints character count + short SHA-256 prefix for confirmation before uploading):

```bash
read -rsp "SECRET_NAME: " VAL && echo
if [ -z "${VAL//[[:space:]]/}" ]; then
  echo "Aborted: value is empty." >&2
else
  printf "Received %d chars (sha256: %s). Upload? [y/N] " "${#VAL}" "$(printf '%s' "$VAL" | sha256sum | cut -c1-8)"
  read -r CONFIRM
  if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
    pnpm exec cf workers secrets update SECRET_NAME --worker <worker-name> --type secret_text --text "$VAL"
  else
    echo "Cancelled."
  fi
fi
unset VAL CONFIRM
```

### Step 3: Update the Admin Dashboard Worker

Immediately set the dashboard Worker's `DERBENT_ADMIN_API_KEY` to the same `$NEW_API_KEY`, otherwise its `/api/admin/*` calls will return `401` (and be recorded as `admin_auth_failed` audit events):

```bash
pnpm exec cf workers secrets update DERBENT_ADMIN_API_KEY --worker <dashboard-worker-name> --type secret_text --text "$NEW_API_KEY"
unset NEW_API_KEY NEW_ENC_KEY
```

### Step 4: Apply migrations and deploy

```bash
pnpm run db:migrate:remote
pnpm run deploy
```

### Step 5: Update local development secrets

Generate separate local values (never reuse production secrets) in `~/.esrar/<project-name>/.dev.vars`.

### Retiring an old encryption key

If you used a key ring, keep `OLD_KEY` until every record encrypted with it has been re-encrypted. Records are re-encrypted with the primary key only when they are rewritten (a user re-enrolls 2FA, or an admin re-saves secret settings via `PATCH /api/admin/settings`). Once step 1 shows no remaining data that depends on the old key, re-run step 2 with the single new key.
