CREATE TABLE users (
    id TEXT PRIMARY KEY,                    -- UUIDv7
    email TEXT NOT NULL UNIQUE,
    email_verified BOOLEAN DEFAULT 0,       -- 0 = False, 1 = True
    phash TEXT NOT NULL,                    -- Password Hash - PBKDF2 (Web Crypto API)
    token_version INTEGER DEFAULT 1,        -- For tracking session validity
    metadata TEXT DEFAULT '{}',             -- JSON user metadata
    two_factor_secret TEXT,                 -- Encrypted Base32 TOTP Secret
    two_factor_enabled BOOLEAN DEFAULT 0,   -- 0 = False, 1 = True
    is_locked BOOLEAN DEFAULT 0,            -- 0 = False, 1 = True

    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Fast lookup by creation timestamp
CREATE INDEX idx_users_created_at ON users(created_at);

-----------------------------------------------

CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,                       -- Can be NULL if user is not known
    action TEXT NOT NULL,               -- 'login_success', 'login_failed', etc.
    email TEXT,                         -- Store email if user_id is null or for convenience
    ip TEXT,
    user_agent TEXT,
    details TEXT,                       -- JSON for extra details
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_email ON audit_logs(email);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX idx_audit_logs_action_created_at ON audit_logs(action, created_at);
CREATE INDEX idx_audit_logs_created_at_action ON audit_logs(created_at, action);

-----------------------------------------------

CREATE TABLE apps (
    id TEXT PRIMARY KEY,                  -- e.g., 'web', 'docs'
    name TEXT NOT NULL,
    description TEXT,
    icon TEXT,                            -- Raw SVG string
    prod_url TEXT NOT NULL,
    dev_url TEXT NOT NULL,
    allow_signups BOOLEAN DEFAULT 1,      -- 0 = False, 1 = True
    allow_logins BOOLEAN DEFAULT 1,       -- 0 = False, 1 = True
    show_on_dashboard BOOLEAN DEFAULT 1,  -- 0 = Hidden from /, 1 = Shown on /
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-----------------------------------------------

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    is_secret BOOLEAN DEFAULT 0
);

-----------------------------------------------

CREATE TABLE IF NOT EXISTS auth_tokens (
    key TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires_at ON auth_tokens(expires_at);

-----------------------------------------------

CREATE TABLE IF NOT EXISTS auth_counters (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_counters_expires_at ON auth_counters(expires_at);

-----------------------------------------------

CREATE TABLE IF NOT EXISTS oauth_identities (
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (provider, provider_user_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oauth_identities_user_id ON oauth_identities(user_id);
