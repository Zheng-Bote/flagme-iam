-- Rolle je Konto (AD-10) und das Ereignis „Aktion abgewiesen“ (AD-35).

-- Die Vorgabe gibt am wenigsten Rechte und hält einen älteren Stand von iam lauffähig,
-- der die Spalte nicht kennt (AD-28).
ALTER TABLE iam.accounts
    ADD COLUMN role text NOT NULL DEFAULT 'viewer'
        CONSTRAINT accounts_role_check CHECK (role IN ('viewer', 'editor', 'admin'));
UPDATE iam.accounts SET role = 'admin' WHERE is_bootstrap_admin;

ALTER TABLE iam.audit_outbox
    DROP CONSTRAINT audit_outbox_kind_check,
    ADD CONSTRAINT audit_outbox_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied')
    ),
    -- Die fehlende Berechtigung; bei allen anderen Arten leer.
    ADD COLUMN permission text,
    ADD CONSTRAINT audit_outbox_permission_check
        CHECK ((kind = 'action_denied') = (permission IS NOT NULL));

GRANT INSERT (permission) ON iam.audit_outbox TO iam_app;
