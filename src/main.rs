use std::process::ExitCode;

use anyhow::Context as _;
use flagme_iam::accounts::Accounts;
use flagme_iam::audit::AuditApi;
use flagme_iam::link::SetupPage;
use flagme_iam::{SERVICE, auth::Auth, probe, service::AuthApi, settings::ServiceSettings};
use service_core::client::channel;
use service_core::contracts::access;
use service_core::contracts::health::{DB, OVERALL};
use service_core::contracts::iam::v1::account_service_server::AccountServiceServer;
use service_core::contracts::iam::v1::audit_service_server::AuditServiceServer;
use service_core::contracts::iam::v1::auth_service_server::AuthServiceServer;
use service_core::health::{Serving, health_reporter};
use service_core::secrets::Key;
use service_core::{db, listen, logging, server, settings, shutdown};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

#[tokio::main]
async fn main() -> ExitCode {
    logging::init(SERVICE);
    logging::exit(run().await)
}

async fn run() -> anyhow::Result<()> {
    let settings: ServiceSettings = settings::read(&settings::path_from_args()?)?;
    let options = settings
        .access
        .connect_options(SERVICE, "flagme-iam")
        .context("Datenbankzugang")?;

    let setup_page = SetupPage::new(&settings.public_url).context("public_url")?;
    let pool = db::pool(options);
    let totp_key = Key::read(&settings.totp_key_file).context("totp_key_file")?;
    let webauthn = channel(settings.webauthn_socket, SERVICE);
    let auth = Auth::new(pool.clone(), webauthn, totp_key);

    let calls = server::layer(access::IAM, settings.default_timeout_ms).context("Aufrufer")?;
    let (reporter, health) = health_reporter();
    // Bis zur ersten Prüfung gilt iam als nicht gesund.
    reporter
        .set_service_status(OVERALL, Serving::NotServing)
        .await;
    reporter.set_service_status(DB, Serving::NotServing).await;

    let stop = shutdown::signal_received()?;
    let listener = listen::service_listener(&settings.socket).await?;
    tracing::info!("iam bereit");
    let server = Server::builder()
        .layer(calls)
        .add_service(health)
        .add_service(AuthServiceServer::new(AuthApi(auth.clone())))
        .add_service(AuditServiceServer::new(AuditApi(pool.clone())))
        .add_service(AccountServiceServer::new(Accounts::new(
            pool.clone(),
            setup_page,
        )))
        .serve_with_incoming(UnixListenerStream::new(listener));
    tokio::select! {
        result = server => result.context("gRPC-Server")?,
        () = probe::run(pool, reporter) => {}
        () = auth.run_purge() => {}
        () = stop => tracing::info!("iam beendet"),
    }
    Ok(())
}
