-- Auth service schema. Apply with any migration tool (golang-migrate,
-- Atlas) or psql. All application queries against these tables are
-- parameterized ($1, $2, ...).

CREATE TABLE IF NOT EXISTS users (
    id             TEXT PRIMARY KEY,
    email          TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    password_hash  TEXT NOT NULL,             -- bcrypt, never plaintext
    role           TEXT NOT NULL DEFAULT 'customer'
                   CHECK (role IN ('customer','seller','store_staff','admin','super_admin')),
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- RBAC: roles and their "resource:action" permissions, editable by a
-- super admin. Seeded from internal/domain.RolePermissions.
CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS permissions (
    name TEXT PRIMARY KEY                     -- e.g. 'product:create'
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_name       TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
    permission_name TEXT NOT NULL REFERENCES permissions(name) ON DELETE CASCADE,
    PRIMARY KEY (role_name, permission_name)
);

-- One row per signed-in device / refresh token. Rotated tokens are kept
-- (revoked_at set, revoke_reason='rotated') so that presenting one again
-- is detectable as token reuse.
CREATE TABLE IF NOT EXISTS sessions (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id          TEXT NOT NULL,
    refresh_token_hash TEXT NOT NULL UNIQUE,  -- SHA-256 of the raw token
    device_id          TEXT NOT NULL DEFAULT '',
    ip_address         TEXT NOT NULL DEFAULT '',
    user_agent         TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    revoke_reason      TEXT                   -- logout|rotated|reuse_detected|device_limit|admin
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sessions_family ON sessions (family_id);

CREATE TABLE IF NOT EXISTS email_verifications (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Audit trail for login attempts (the live lockout counters are in
-- Redis; this table is for investigation and alerting).
CREATE TABLE IF NOT EXISTS login_attempts (
    id         BIGSERIAL PRIMARY KEY,
    email      TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    device_id  TEXT NOT NULL DEFAULT '',
    success    BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_email_time
    ON login_attempts (email, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
    ON login_attempts (ip_address, created_at DESC);
