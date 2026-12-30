# flagme-iam

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Identität und Zugriff. Konten, Rollen, Gruppen, Passkeys, Einrichtungslinks und Sessions; die Prüfung der Passkeys übernimmt `flagme-webauthn`.

- `flagme-iam <einstellungen.json>` läuft mit der Rolle `iam_app` und meldet über gRPC Health zwei Einträge: gesamt und `db`. Er führt nie Migrationen aus.
- `flagme-iam-migrate <einstellungen.json>` läuft als eigener Schritt mit der Rolle `iam_owner`.
- `flagme-iam-bootstrap <einstellungen.json> <benutzername>` legt den ersten Admin an und gibt seinen Einrichtungslink aus.

Bootstrap, Passkey-Einrichtung, Anmeldung, Abmeldung und jede Änderung an Konten und Gruppen merken in derselben Transaktion ein Audit-Ereignis in `iam.audit_outbox` vor. Die api holt es über `AuditService` ab und quittiert; Quittiertes wird sofort gelöscht.

Jedes Konto hat genau eine Rolle; der erste Admin bekommt `admin`, jedes andere ohne Angabe `viewer`. iam liest sie bei jeder Auflösung einer Session neu und liefert im `Principal` nur ihre Berechtigungen und die Gruppen des Kontos; die Zuordnung steht in `contracts/permissions/` im Haupt-Repo. `AccountService` prüft die verlangte Berechtigung selbst. Fehlt sie, merkt iam das Ereignis `action_denied` mit dem Namen der Berechtigung vor und antwortet erst danach; lässt es sich nicht vormerken, endet der Aufruf als Datenbankfehler.

## Konten ändern

Ansehen verlangt `user.read`, Ändern `user.manage`. Für jede Änderung an einem Konto sperrt iam das handelnde und das betroffene Konto und prüft Rolle und Status des Handelnden in derselben Transaktion erneut. Mehrere Felder ändern sich ganz oder gar nicht; ein unveränderter Wert ist kein Ereignis.

- Niemand ändert die eigene Rolle oder den eigenen Status. Der erste Admin behält die Rolle `admin`, ein anderer Admin darf ihn aber sperren.
- `disabled` und `locked` wirken gleich: Anmeldung und Einrichtung werden abgewiesen, Sessions und offene Links gelöscht. Nach dem Aktivieren gilt nichts davon wieder.
- Der Einrichtungslink gilt 24 Stunden und einmal und steht nur in der Antwort; gespeichert ist sein Hash. Solange ein aktives Konto keinen Passkey hat, erzeugt `CreateSetupLink` einen neuen, der alte gilt dann nicht mehr.
- Gruppennamen sind ohne Rücksicht auf Groß- und Kleinschreibung eindeutig.

`tests/database.rs` prüft alle Abläufe gegen die Datenbank `flagme_test` und läuft nur über `deploy/dev/flagme test-db` im Haupt-Repo.

Jede Abfrage des Service läuft in einer Transaktion aus `service_core::db::begin`; `statement_timeout` und `transaction_timeout` begrenzen sie auf die Restzeit des Aufrufs. `default_timeout_ms` in den Einstellungen begrenzt Aufrufe ohne `grpc-timeout` (Vorgabe 5000).

Jede Migration vergibt die Rechte von `iam_app` auf ihre Tabellen ausdrücklich selbst. Einrichten und Starten: `deploy/` im Haupt-Repo.
