-- Die Laufzeitrolle prüft die Mindestversion des Schemas (AD-28), mehr nicht.
-- Rechte auf Tabellen vergibt jede Migration einzeln, damit nichts versehentlich offen ist.
GRANT SELECT ON TABLE iam._sqlx_migrations TO iam_app;
