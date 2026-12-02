-- Schema do contexto Usuários (PostgreSQL).
-- Mesmas tabelas/colunas do template C#: tipos portáveis, IDs gerados pela aplicação.

CREATE TABLE users_role (
    id           UUID PRIMARY KEY,
    tenant_id    UUID         NOT NULL,
    name         VARCHAR(50)  NOT NULL,
    description  VARCHAR(250),
    created_at   TIMESTAMPTZ  NOT NULL,
    version      BIGINT       NOT NULL
);
CREATE UNIQUE INDEX ux_users_role_tenant_name ON users_role (tenant_id, name);

CREATE TABLE users_user (
    id                     UUID PRIMARY KEY,
    tenant_id              UUID          NOT NULL,
    email                  VARCHAR(254)  NOT NULL,
    name                   VARCHAR(150)  NOT NULL,
    password_hash          VARCHAR(256)  NOT NULL,
    status                 VARCHAR(32)   NOT NULL,
    created_at             TIMESTAMPTZ   NOT NULL,
    email_verified_at      TIMESTAMPTZ,
    last_login_at          TIMESTAMPTZ,
    failed_login_attempts  INTEGER       NOT NULL,
    locked_until           TIMESTAMPTZ,
    deactivated_at         TIMESTAMPTZ,
    version                BIGINT        NOT NULL
);
CREATE UNIQUE INDEX ux_users_user_tenant_email ON users_user (tenant_id, email);
CREATE INDEX ix_users_user_tenant_name ON users_user (tenant_id, name);

CREATE TABLE users_user_role (
    user_id      UUID        NOT NULL REFERENCES users_user (id) ON DELETE CASCADE,
    role_id      UUID        NOT NULL REFERENCES users_role (id),
    assigned_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE users_user_token (
    id          UUID PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES users_user (id) ON DELETE CASCADE,
    purpose     VARCHAR(32) NOT NULL,
    token_hash  VARCHAR(64) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);
CREATE INDEX ix_users_user_token_user ON users_user_token (user_id);

CREATE TABLE infra_outbox (
    id            UUID PRIMARY KEY,
    tenant_id     UUID          NOT NULL,
    event_type    VARCHAR(200)  NOT NULL,
    payload       TEXT          NOT NULL,
    occurred_at   TIMESTAMPTZ   NOT NULL,
    processed_at  TIMESTAMPTZ,
    attempts      INTEGER       NOT NULL,
    last_error    VARCHAR(2000)
);
CREATE INDEX ix_infra_outbox_pending ON infra_outbox (processed_at, occurred_at);

CREATE TABLE infra_inbox (
    message_id    UUID         NOT NULL,
    consumer      VARCHAR(200) NOT NULL,
    processed_at  TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (message_id, consumer)
);
