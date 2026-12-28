-- Konten, Einrichtungslinks, Passkeys, Zwischenstände und Sessions (AD-24, AD-47).
-- Tokens stehen nur als SHA-256 in der Datenbank.

CREATE TABLE iam.accounts (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_name text NOT NULL CHECK (user_name ~ '^[a-z0-9._-]{1,64}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
    is_bootstrap_admin boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT accounts_user_name_key UNIQUE (user_name)
);
-- Höchstens ein Konto aus dem Bootstrap.
CREATE UNIQUE INDEX accounts_one_bootstrap_admin ON iam.accounts (is_bootstrap_admin)
    WHERE is_bootstrap_admin;

CREATE TABLE iam.setup_links (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id uuid NOT NULL REFERENCES iam.accounts ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz
);
-- Je Konto höchstens ein offener Link.
CREATE UNIQUE INDEX setup_links_one_open ON iam.setup_links (account_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE iam.passkeys (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id uuid NOT NULL REFERENCES iam.accounts ON DELETE CASCADE,
    credential_id bytea NOT NULL,
    credential bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    CONSTRAINT passkeys_credential_id_key UNIQUE (credential_id)
);
CREATE INDEX passkeys_account_id_idx ON iam.passkeys (account_id);

-- Zufällige statt zeitlich sortierter id, weil der Browser sie kennt.
CREATE TABLE iam.ceremonies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Gesetzt bei der Einrichtung; bei der Anmeldung ist das Konto noch unbekannt.
    setup_link_id uuid UNIQUE REFERENCES iam.setup_links ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('setup', 'login')),
    state bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK ((kind = 'setup') = (setup_link_id IS NOT NULL))
);
CREATE INDEX ceremonies_expires_at_idx ON iam.ceremonies (expires_at);

CREATE TABLE iam.sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id uuid NOT NULL REFERENCES iam.accounts ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_account_id_idx ON iam.sessions (account_id);

GRANT SELECT, INSERT ON iam.accounts TO iam_app;
GRANT SELECT, INSERT ON iam.setup_links TO iam_app;
GRANT UPDATE (used_at, revoked_at) ON iam.setup_links TO iam_app;
GRANT SELECT, INSERT ON iam.passkeys TO iam_app;
GRANT UPDATE (credential, last_used_at) ON iam.passkeys TO iam_app;
GRANT SELECT, INSERT, DELETE ON iam.ceremonies TO iam_app;
GRANT SELECT, INSERT, DELETE ON iam.sessions TO iam_app;
GRANT UPDATE (last_used_at) ON iam.sessions TO iam_app;
