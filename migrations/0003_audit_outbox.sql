-- Vorgemerkte Audit-Ereignisse, bis die api sie gespeichert und quittiert hat (AD-15, AD-35).
-- Nur IDs, Art und Zeit (AD-44).

CREATE TABLE iam.audit_outbox (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    kind text NOT NULL
        CHECK (kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out')),
    -- Ohne Fremdschlüssel: Ein Ereignis überlebt sein Konto.
    account_id uuid NOT NULL,
    -- Leer beim Bootstrap, denn es gibt keine Anfrage.
    request_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT now()
);

-- ID und Zeit vergibt immer die Datenbank; Vorgemerktes ist unveränderlich.
GRANT SELECT, DELETE ON iam.audit_outbox TO iam_app;
GRANT INSERT (kind, account_id, request_id) ON iam.audit_outbox TO iam_app;
