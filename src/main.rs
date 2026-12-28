use anyhow::Context as _;
use flagme_iam::{auth::Auth, probe, service::AuthApi, settings::ServiceSettings};
use service_core::contracts::health::{DB, OVERALL};
use service_core::contracts::iam::v1::auth_service_server::AuthServiceServer;
use service_core::health::{Serving, health_reporter, uds_channel};
use service_core::{listen, settings, shutdown};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let settings: ServiceSettings = settings::read(&settings::path_from_args()?)?;
    let options = settings
        .access
        .connect_options("flagme-iam")
        .context("Datenbankzugang")?;

    let pool = probe::pool(options);
    let auth = Auth::new(pool.clone(), uds_channel(settings.webauthn_socket));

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
        .add_service(health)
        .add_service(AuthServiceServer::new(AuthApi(auth.clone())))
        .serve_with_incoming(UnixListenerStream::new(listener));
    tokio::select! {
        result = server => result.context("gRPC-Server")?,
        () = probe::run(pool, reporter) => {}
        () = auth.run_purge() => {}
        () = stop => tracing::info!("iam beendet"),
    }
    Ok(())
}
