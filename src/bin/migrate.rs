//! Eigener Schritt mit der Eigentümerrolle, nie Teil des Service (AD-28).

use anyhow::Context as _;
use flagme_iam::{SERVICE, migrator};
use service_core::db::{self, MigrateSettings};
use service_core::settings;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let settings: MigrateSettings = settings::read(&settings::path_from_args()?)?;
    let options = settings
        .access
        .connect_options(SERVICE, "flagme-iam-migrate")
        .context("Datenbankzugang")?;
    db::migrate(&options, &migrator())
        .await
        .context("Migration")?;
    println!("Schema iam ist aktuell.");
    Ok(())
}
