# flagme-iam

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Identität und Zugriff. Konten, Rollen, Gruppen, Passkeys, TOTP, Einrichtungslinks und Sessions; die Prüfung der Passkeys übernimmt `flagme-webauthn`.

- `flagme-iam <einstellungen.json>` läuft mit der Rolle `iam_app` und meldet über gRPC Health zwei Einträge: gesamt und `db`. Er führt nie Migrationen aus.
- `flagme-iam-migrate <einstellungen.json>` läuft als eigener Schritt mit der Rolle `iam_owner`.
- `flagme-iam-bootstrap <einstellungen.json> <benutzername>` legt den ersten Admin an und gibt seinen Einrichtungslink aus.

Bootstrap, Einrichtung von Passkey und TOTP, Anmeldung, Abmeldung und jede Änderung an Konten und Gruppen merken in derselben Transaktion ein Audit-Ereignis in `iam.audit_outbox` vor. Die api holt es über `AuditService` ab und quittiert; Quittiertes wird sofort gelöscht.

Jedes Konto hat genau eine Rolle; der erste Admin bekommt `admin`, jedes andere ohne Angabe `viewer`. iam liest sie bei jeder Auflösung einer Session neu und liefert im `Principal` nur ihre Berechtigungen und die Gruppen des Kontos; die Zuordnung steht in `contracts/permissions/` im Haupt-Repo. `AccountService` prüft die verlangte Berechtigung selbst. Fehlt sie, merkt iam das Ereignis `action_denied` mit dem Namen der Berechtigung vor und antwortet erst danach; lässt es sich nicht vormerken, endet der Aufruf als Datenbankfehler.

## TOTP

RFC 6238 mit SHA-1, sechs Stellen und 30 Sekunden, höchstens ein Zeitschritt Abweichung. `src/totp.rs` enthält Einrichtung, Anmeldung und Bremse.

- Einrichten setzt einen Passkey und eine höchstens 10 Minuten alte Anmeldung voraus. Ein neuer Versuch ersetzt den offenen; nach 15 Minuten gilt er nicht mehr und wird gelöscht. Erst ein richtiger Code aktiviert TOTP, ein aktives lässt sich nicht ersetzen.
- Das Geheimnis steht nur in der Antwort auf `StartTotpSetup`. In `iam.totp` liegt es verschlüsselt mit dem Schlüssel aus `totp_key_file`, gebunden an Tabelle und Konto. Fehlt die Datei oder ist sie für andere lesbar, startet iam nicht; passt der Schlüssel nicht zu einer Zeile, endet die Anmeldung als interner Fehler.
- Jeder Code zählt je Konto einmal, auch der zum Bestätigen. Danach gelten nur noch spätere.
- Ab dem fünften Fehlversuch in Folge zählt eine Minute lang kein Code, danach je weiterem Fehlversuch doppelt so lange, höchstens eine Stunde. Währenddessen wird nicht weitergezählt. Zurück setzt sie eine Anmeldung mit TOTP; beim Zurücksetzen der Faktoren fällt sie mit dem TOTP weg. Der Passkey bleibt frei.
- Jede Abweisung ist `LOGIN_REJECTED`, auch bei unbekanntem Namen, gesperrtem Konto, fehlendem TOTP oder wirkender Bremse.

## Konten ändern

Ansehen verlangt `user.read`, Ändern `user.manage`. Für jede Änderung an einem Konto sperrt iam das handelnde und das betroffene Konto und prüft in derselben Transaktion erneut, ob Rolle und Status des Handelnden noch stimmen und er noch eine Session hat. Mehrere Felder ändern sich ganz oder gar nicht; ein unveränderter Wert ist kein Ereignis.

- Niemand ändert die eigene Rolle oder den eigenen Status. Der erste Admin behält die Rolle `admin`, ein anderer Admin darf ihn aber sperren.
- `disabled` und `locked` wirken gleich: Anmeldung und Einrichtung werden abgewiesen, Sessions und offene Links gelöscht. Nach dem Aktivieren gilt nichts davon wieder.
- Der Einrichtungslink gilt 24 Stunden und einmal und steht nur in der Antwort; gespeichert ist sein Hash. Solange ein aktives Konto keinen Passkey hat, erzeugt `CreateSetupLink` einen neuen, der alte gilt dann nicht mehr.
- `ResetFactors` löscht alle Passkeys, TOTP, Sessions und den offenen Link eines Kontos; Rolle, Status und Gruppen bleiben. Ein aktives Konto bekommt in derselben Transaktion einen neuen Link. Ein gesperrtes oder deaktiviertes bekommt keinen, nach dem Aktivieren erzeugt ihn `CreateSetupLink`. Abgewiesen werden das eigene Konto und ein Konto ohne Passkey; ein zweiter Aufruf lässt den ersten Link deshalb gelten. Ereignisse sind `factors_reset` und, mit Link, `setup_link_issued`.
- Gruppennamen sind ohne Rücksicht auf Groß- und Kleinschreibung eindeutig.

`tests/database.rs` prüft alle Abläufe gegen die Datenbank `flagme_test` und läuft nur über `deploy/dev/flagme test-db` im Haupt-Repo.

Jede Abfrage des Service läuft in einer Transaktion aus `service_core::db::begin`; `statement_timeout` und `transaction_timeout` begrenzen sie auf die Restzeit des Aufrufs. `default_timeout_ms` in den Einstellungen begrenzt Aufrufe ohne `grpc-timeout` (Vorgabe 5000).

Die api vor iam aktualisieren: Ein älterer Stand der api kennt neue Ereignisse nicht und lässt sie in der Outbox liegen.

Jede Migration vergibt die Rechte von `iam_app` auf ihre Tabellen ausdrücklich selbst. Einrichten und Starten: `deploy/` im Haupt-Repo.
