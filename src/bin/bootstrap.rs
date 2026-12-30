//! Gibt den Einrichtungslink des ersten Admins auf der Konsole aus, sonst nirgends.

use std::path::Path;

use anyhow::{Context as _, bail};
use flagme_iam::{SERVICE, bootstrap, link::SetupPage, settings::ServiceSettings};
use service_core::{db, settings};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, user_name] = args.as_slice() else {
        bail!("Aufruf: flagme-iam-bootstrap <einstellungen.json> <benutzername>");
    };
    let settings: ServiceSettings = settings::read(Path::new(path))?;
    let page = SetupPage::new(&settings.public_url).context("public_url")?;
    let options = settings
        .access
        .connect_options(SERVICE, "flagme-iam-bootstrap")
        .context("Datenbankzugang")?;
    let done = bootstrap::run(&db::pool(options), user_name).await?;
    let link = page.link(&done.link_token);
    let state = if done.created {
        "angelegt"
    } else {
        "schon vorhanden, frühere Links sind ungültig"
    };
    println!("Admin „{}“ {state}.", done.user_name);
    println!("Einrichtungslink, 24 Stunden gültig:\n{link}");
    Ok(())
}
