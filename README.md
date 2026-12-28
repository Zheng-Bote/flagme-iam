# flagme-iam

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Identität und Zugriff. Konten, Passkeys, Einrichtungslinks und Sessions; die Prüfung der Passkeys übernimmt `flagme-webauthn`.

- `flagme-iam <einstellungen.json>` läuft mit der Rolle `iam_app` und meldet über gRPC Health zwei Einträge: gesamt und `db`. Er führt nie Migrationen aus.
- `flagme-iam-migrate <einstellungen.json>` läuft als eigener Schritt mit der Rolle `iam_owner`.
- `flagme-iam-bootstrap <einstellungen.json> <benutzername>` legt den ersten Admin an und gibt seinen Einrichtungslink aus.

`tests/database.rs` prüft alle Abläufe gegen die Datenbank `flagme_test` und läuft nur über `deploy/dev/flagme test-db` im Haupt-Repo.

Jede Migration vergibt die Rechte von `iam_app` auf ihre Tabellen ausdrücklich selbst. Einrichten und Starten: `deploy/` im Haupt-Repo.
