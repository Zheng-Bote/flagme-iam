# flagme-iam

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Identität und Zugriff. Konten, Rollen, Passkeys, Einrichtungslinks und Sessions; die Prüfung der Passkeys übernimmt `flagme-webauthn`.

- `flagme-iam <einstellungen.json>` läuft mit der Rolle `iam_app` und meldet über gRPC Health zwei Einträge: gesamt und `db`. Er führt nie Migrationen aus.
- `flagme-iam-migrate <einstellungen.json>` läuft als eigener Schritt mit der Rolle `iam_owner`.
- `flagme-iam-bootstrap <einstellungen.json> <benutzername>` legt den ersten Admin an und gibt seinen Einrichtungslink aus.

Bootstrap, Passkey-Einrichtung, Anmeldung und Abmeldung merken in derselben Transaktion ein Audit-Ereignis in `iam.audit_outbox` vor. Die api holt es über `AuditService` ab und quittiert; Quittiertes wird sofort gelöscht.

Jedes Konto hat genau eine Rolle; der erste Admin bekommt `admin`, jedes andere ohne Angabe `viewer`. iam liest sie bei jeder Auflösung einer Session neu und liefert im `Principal` nur ihre Berechtigungen; die Zuordnung steht in `contracts/permissions/` im Haupt-Repo. `AccountService` prüft die verlangte Berechtigung selbst. Fehlt sie, merkt iam das Ereignis `action_denied` mit dem Namen der Berechtigung vor und antwortet erst danach; lässt es sich nicht vormerken, endet der Aufruf als Datenbankfehler.

`tests/database.rs` prüft alle Abläufe gegen die Datenbank `flagme_test` und läuft nur über `deploy/dev/flagme test-db` im Haupt-Repo.

Jede Abfrage des Service läuft in einer Transaktion aus `service_core::db::begin`; `statement_timeout` und `transaction_timeout` begrenzen sie auf die Restzeit des Aufrufs. `default_timeout_ms` in den Einstellungen begrenzt Aufrufe ohne `grpc-timeout` (Vorgabe 5000).

Jede Migration vergibt die Rechte von `iam_app` auf ihre Tabellen ausdrücklich selbst. Einrichten und Starten: `deploy/` im Haupt-Repo.
