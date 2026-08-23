-- charset/collation: utf8mb4 with a binary collation, because every
-- identifier this library compares — emails (pre-lowercased), role
-- names, permission strings, statuses, scopes — is compared by exact,
-- case-sensitive string equality (Validation Rules → Role Names,
-- Permission Strings, Status Values).

CREATE TABLE users (
    id                CHAR(32)        NOT NULL,
    email             VARCHAR(254)    NOT NULL,
    password_hash     VARCHAR(255)    NOT NULL,
    name              VARCHAR(255)        NULL,
    roles             JSON            NOT NULL,
    status            VARCHAR(32)     NOT NULL,
    email_verified_at BIGINT UNSIGNED     NULL,
    totp_secret_enc   VARBINARY(512)      NULL,
    totp_enabled      TINYINT(1)      NOT NULL DEFAULT 0,
    totp_last_step    BIGINT              NULL,
    pending_email     VARCHAR(254)        NULL,
    created_at        BIGINT UNSIGNED NOT NULL,
    updated_at        BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_created (created_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE roles (
    name        VARCHAR(64)     NOT NULL,
    permissions JSON            NOT NULL,
    -- NOT NULL with no DEFAULT: `scoped` is a required field on both
    -- definition operations, so there is no value a writer that omitted
    -- it should get. A column default would supply one.
    scoped      TINYINT(1)      NOT NULL,
    created_at  BIGINT UNSIGNED NOT NULL,
    updated_at  BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The GROUP ENTITY table. Named `user_groups` rather than `groups`
-- because GROUPS is a reserved word in MySQL 8.0 (the window-frame
-- unit), and a table whose every statement needs backticks is a
-- standing trap: the first statement written without them is a syntax
-- error found at runtime. `user_groups` needs no quoting anywhere and
-- reads correctly next to `user_group_members`.
CREATE TABLE user_groups (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name       VARCHAR(64)     NOT NULL,
    roles      JSON            NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_groups_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The MEMBERSHIP relation. The composite primary key is what makes
-- membership idempotent by construction: a user cannot be in a group
-- twice, so `addGroupMember` is an INSERT IGNORE and needs no read to
-- decide. idx_members_group is the index the membership filter and the
-- membership cascade both drive from.
CREATE TABLE user_group_members (
    user_id  CHAR(32)        NOT NULL,
    group_id BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (user_id, group_id),
    KEY idx_members_group (group_id),
    CONSTRAINT fk_members_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_members_group
        FOREIGN KEY (group_id) REFERENCES user_groups (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE permissions (
    id         CHAR(32)        NOT NULL,
    name       VARCHAR(128)    NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_permissions_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE refresh_tokens (
    id             CHAR(32)        NOT NULL,
    user_id        CHAR(32)        NOT NULL,
    token_hash     CHAR(64)        NOT NULL,
    expires_at     BIGINT UNSIGNED NOT NULL,
    revoked_at     BIGINT UNSIGNED     NULL,
    replaced_by_id CHAR(32)            NULL,
    parent_id      CHAR(32)            NULL,
    -- The session identity binding: the jti of the access token issued
    -- alongside this record, written by bindAccessJTI at issue time and
    -- read by findByAccessJTI. CHAR(32) because a jti is
    -- bin2hex(random->bytes(16)), the same width used_jtis.jti carries.
    -- NULLable, because the record exists for the instant between insert
    -- and bind, and because a record minted before this column existed
    -- carries none -- which Session Identity treats as "cannot identify
    -- the caller" and therefore as sparing nothing.
    access_jti     CHAR(32)            NULL,
    user_agent     VARCHAR(512)        NULL,
    ip             VARCHAR(45)         NULL,
    created_at     BIGINT UNSIGNED NOT NULL,
    last_used_at   BIGINT UNSIGNED     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_refresh_hash (token_hash),
    UNIQUE KEY uq_refresh_parent (parent_id),
    KEY idx_refresh_user (user_id, revoked_at, expires_at),
    KEY idx_refresh_replaced (replaced_by_id),
    -- findByAccessJTI searches the whole table by exact string equality,
    -- on every "all sessions except mine" call. A plain index, not
    -- UNIQUE: a jti is unique by construction, but uniqueness here would
    -- be a constraint the schema cannot usefully enforce over NULLs and
    -- would turn a re-bind into a write failure rather than a no-op.
    KEY idx_refresh_access_jti (access_jti)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE one_time_tokens (
    id         CHAR(32)        NOT NULL,
    user_id    CHAR(32)        NOT NULL,
    purpose    VARCHAR(32)     NOT NULL,
    token_hash CHAR(64)        NOT NULL,
    payload    JSON                NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    used_at    BIGINT UNSIGNED     NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_ott_purpose_hash (purpose, token_hash),
    KEY idx_ott_user_purpose (user_id, purpose, used_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE recovery_codes (
    id         CHAR(32)        NOT NULL,
    user_id    CHAR(32)        NOT NULL,
    code_hash  CHAR(64)        NOT NULL,
    used_at    BIGINT UNSIGNED     NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_recovery_user_hash (user_id, code_hash),
    KEY idx_recovery_user_unused (user_id, used_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE login_attempts (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    identifier VARCHAR(254)    NOT NULL,
    ip         VARCHAR(45)         NULL,
    success    TINYINT(1)      NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    KEY idx_attempts_identifier (identifier, created_at),
    KEY idx_attempts_success (identifier, success, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE used_jtis (
    -- CHAR(32): a jti is bin2hex(random->bytes(16)) — 16 octets, 32 hex
    -- characters — as a property of how CTGJWTService::issue generates it.
    -- CHAR(64) is the width of a SHA-256 hex digest, which this column
    -- does not hold; the two are not interchangeable, and the wider one
    -- would pad.
    jti           CHAR(32)        NOT NULL,
    purpose       VARCHAR(32)     NOT NULL,
    user_id       CHAR(32)        NOT NULL,
    failure_count INT UNSIGNED    NOT NULL DEFAULT 0,
    consumed_at   BIGINT UNSIGNED     NULL,
    expires_at    BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (jti),
    KEY idx_jti_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
