# flagme-iam

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Identität und Zugriff. Bisher: Datenbankzugang, Migration und Health.

- `flagme-iam <einstellungen.json>` läuft mit der Rolle `iam_app` und meldet über gRPC Health zwei Einträge: gesamt und `db`. Er führt nie Migrationen aus.
- `flagme-iam-migrate <einstellungen.json>` läuft als eigener Schritt mit der Rolle `iam_owner`.

Jede Migration vergibt die Rechte von `iam_app` auf ihre Tabellen ausdrücklich selbst. Einrichten und Starten: `deploy/` im Haupt-Repo.
