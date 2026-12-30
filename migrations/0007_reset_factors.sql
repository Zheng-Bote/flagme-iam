-- Faktoren zurücksetzen (AD-47) und das Ereignis dazu (AD-35).

ALTER TABLE iam.audit_outbox
    DROP CONSTRAINT audit_outbox_kind_check,
    ADD CONSTRAINT audit_outbox_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied',
                 'account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                 'group_created', 'group_member_added', 'group_member_removed',
                 'totp_registered', 'factors_reset')
    ),
    DROP CONSTRAINT audit_outbox_target_check,
    ADD CONSTRAINT audit_outbox_target_check CHECK (
        (kind IN ('account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                  'group_member_added', 'group_member_removed', 'factors_reset'))
        = (target_account_id IS NOT NULL)
    );

GRANT DELETE ON iam.passkeys TO iam_app;
