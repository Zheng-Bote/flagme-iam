//! Gibt den Einrichtungslink des ersten Admins auf der Konsole aus, sonst nirgends.

use std::path::Path;

use anyhow::{Context as _, bail};
use flagme_iam::{SERVICE, bootstrap, settings::ServiceSettings};
use service_core::{db, settings};
use url::Url;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, user_name] = args.as_slice() else {
        bail!("Aufruf: flagme-iam-bootstrap <einstellungen.json> <benutzername>");
    };
    let settings: ServiceSettings = settings::read(Path::new(path))?;
    let mut link = Url::parse(&settings.public_url)
        .context("public_url")?
        .join("setup")
        .context("public_url")?;
    let options = settings
        .access
        .connect_options(SERVICE, "flagme-iam-bootstrap")
        .context("Datenbankzugang")?;
    let done = bootstrap::run(&db::pool(options), user_name).await?;
    // Im Fragment, damit der Token in keinem Serverlog steht.
    link.set_fragment(Some(&format!("token={}", done.link_token.expose())));
    let state = if done.created {
        "angelegt"
    } else {
        "schon vorhanden, frühere Links sind ungültig"
    };
    println!("Admin „{}“ {state}.", done.user_name);
    println!("Einrichtungslink, 24 Stunden gültig:\n{link}");
    Ok(())
}
