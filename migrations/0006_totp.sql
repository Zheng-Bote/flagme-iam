-- TOTP je Konto (AD-26, AD-47) und das Ereignis „TOTP eingerichtet“ (AD-35).

CREATE TABLE iam.totp (
    -- Zugleich die ID der Zeile: Der Chiffretext ist an sie gebunden und gilt deshalb nur
    -- für dieses Konto. Höchstens ein TOTP je Konto, offen oder bestätigt.
    account_id uuid PRIMARY KEY REFERENCES iam.accounts ON DELETE CASCADE,
    -- Das Geheimnis steht nur verschlüsselt hier: Nonce, dahinter der Chiffretext.
    key_id text NOT NULL,
    secret bytea NOT NULL CHECK (octet_length(secret) = 24 + 20 + 16),
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Leer, solange kein Code das Einrichten bestätigt hat; dann gilt TOTP noch nicht.
    confirmed_at timestamptz,
    -- Zuletzt benutzter Zeitschritt; dieser und ältere gelten nicht mehr.
    last_step bigint,
    -- Fehlversuche seit der letzten Anmeldung mit TOTP und die Bremse, die daraus folgt.
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    locked_until timestamptz,
    CONSTRAINT totp_confirmed_check CHECK ((confirmed_at IS NULL) = (last_step IS NULL))
);
-- Zum Aufräumen offener Versuche.
CREATE INDEX totp_open_idx ON iam.totp (created_at) WHERE confirmed_at IS NULL;

ALTER TABLE iam.audit_outbox
    DROP CONSTRAINT audit_outbox_kind_check,
    ADD CONSTRAINT audit_outbox_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied',
                 'account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                 'group_created', 'group_member_added', 'group_member_removed',
                 'totp_registered')
    );

-- Das Geheimnis eines TOTP ist unveränderlich; ein neuer Versuch ist eine neue Zeile.
GRANT SELECT, DELETE, INSERT (account_id, key_id, secret) ON iam.totp TO iam_app;
GRANT UPDATE (confirmed_at, last_step, failures, locked_until) ON iam.totp TO iam_app;
