-- Schema do contexto Usuários (SQLite). Mesmo modelo do Postgres com os tipos do SQLite:
-- UUID → BLOB (16 bytes), instantes → TEXT (RFC 3339, UTC).

CREATE TABLE users_role (
    id           BLOB PRIMARY KEY,
    tenant_id    BLOB    NOT NULL,
    name         TEXT    NOT NULL,
    description  TEXT,
    created_at   TEXT    NOT NULL,
    version      INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_users_role_tenant_name ON users_role (tenant_id, name);

CREATE TABLE users_user (
    id                     BLOB PRIMARY KEY,
    tenant_id              BLOB    NOT NULL,
    email                  TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    password_hash          TEXT    NOT NULL,
    status                 TEXT    NOT NULL,
    created_at             TEXT    NOT NULL,
    email_verified_at      TEXT,
    last_login_at          TEXT,
    failed_login_attempts  INTEGER NOT NULL,
    locked_until           TEXT,
    deactivated_at         TEXT,
    version                INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_users_user_tenant_email ON users_user (tenant_id, email);
CREATE INDEX ix_users_user_tenant_name ON users_user (tenant_id, name);

CREATE TABLE users_user_role (
    user_id      BLOB NOT NULL REFERENCES users_user (id) ON DELETE CASCADE,
    role_id      BLOB NOT NULL REFERENCES users_role (id),
    assigned_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE users_user_token (
    id          BLOB PRIMARY KEY,
    user_id     BLOB NOT NULL REFERENCES users_user (id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL,
    token_hash  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT
);
CREATE INDEX ix_users_user_token_user ON users_user_token (user_id);

CREATE TABLE infra_outbox (
    id            BLOB PRIMARY KEY,
    tenant_id     BLOB    NOT NULL,
    event_type    TEXT    NOT NULL,
    payload       TEXT    NOT NULL,
    occurred_at   TEXT    NOT NULL,
    processed_at  TEXT,
    attempts      INTEGER NOT NULL,
    last_error    TEXT
);
CREATE INDEX ix_infra_outbox_pending ON infra_outbox (processed_at, occurred_at);

CREATE TABLE infra_inbox (
    message_id    BLOB NOT NULL,
    consumer      TEXT NOT NULL,
    processed_at  TEXT NOT NULL,
    PRIMARY KEY (message_id, consumer)
);
