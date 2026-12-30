-- Gruppen, Änderungen an Konten und ihre Ereignisse (AD-1, AD-35, AD-47).

CREATE TABLE iam.groups (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now()
);
-- Ohne Unterschied zwischen Groß und Klein, unabhängig von der Sortierung der Datenbank;
-- normalisiert, weil dasselbe „ü“ als ein oder zwei Zeichen ankommen kann.
CREATE UNIQUE INDEX groups_name_key
    ON iam.groups (casefold(normalize(name, NFC) COLLATE pg_unicode_fast));

CREATE TABLE iam.group_members (
    account_id uuid NOT NULL REFERENCES iam.accounts ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES iam.groups ON DELETE CASCADE,
    PRIMARY KEY (account_id, group_id)
);
CREATE INDEX group_members_group_id_idx ON iam.group_members (group_id);

ALTER TABLE iam.audit_outbox
    DROP CONSTRAINT audit_outbox_kind_check,
    ADD CONSTRAINT audit_outbox_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied',
                 'account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                 'group_created', 'group_member_added', 'group_member_removed')
    ),
    -- Das betroffene Konto; `account_id` ist das handelnde.
    ADD COLUMN target_account_id uuid,
    ADD CONSTRAINT audit_outbox_target_check CHECK (
        (kind IN ('account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                  'group_member_added', 'group_member_removed'))
        = (target_account_id IS NOT NULL)
    ),
    ADD COLUMN group_id uuid,
    ADD CONSTRAINT audit_outbox_group_check CHECK (
        (kind IN ('group_created', 'group_member_added', 'group_member_removed'))
        = (group_id IS NOT NULL)
    ),
    -- Neue Rolle oder neuer Status, nie ein Name (AD-44).
    ADD COLUMN new_value text,
    ADD CONSTRAINT audit_outbox_new_value_check CHECK (
        CASE
            WHEN kind IN ('account_created', 'role_changed')
                THEN new_value IS NOT NULL AND new_value IN ('viewer', 'editor', 'admin')
            WHEN kind = 'status_changed'
                THEN new_value IS NOT NULL AND new_value IN ('active', 'disabled', 'locked')
            ELSE new_value IS NULL
        END
    );

-- Name und Kennzeichen des ersten Admins bleiben unveränderlich.
GRANT UPDATE (role, status) ON iam.accounts TO iam_app;
GRANT SELECT, INSERT (name) ON iam.groups TO iam_app;
GRANT SELECT, DELETE, INSERT (account_id, group_id) ON iam.group_members TO iam_app;
GRANT INSERT (target_account_id, group_id, new_value) ON iam.audit_outbox TO iam_app;
