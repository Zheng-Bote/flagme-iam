//! Eigener Schritt mit der Eigentümerrolle, nie Teil des Service (AD-28).

use anyhow::Context as _;
use flagme_iam::{migrator, settings::MigrateSettings};
use service_core::settings;
use sqlx::{Connection as _, PgConnection};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let settings: MigrateSettings = settings::read(&settings::path_from_args()?)?;
    let options = settings
        .access
        .connect_options("flagme-iam-migrate")
        .context("Datenbankzugang")?;
    let mut connection = PgConnection::connect_with(&options)
        .await
        .context("Verbindung zur Datenbank")?;
    migrator().run(&mut connection).await.context("Migration")?;
    connection.close().await?;
    println!("Schema iam ist aktuell.");
    Ok(())
}
