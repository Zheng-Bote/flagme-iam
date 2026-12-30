//! Abläufe gegen echtes PostgreSQL, nur in der Datenbank `flagme_test`.
//!
//! Aufruf: `deploy/dev/flagme test-db` im Haupt-Repo. Alle Tabellen werden dabei
//! gelöscht und neu angelegt.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use flagme_iam::accounts::Accounts;
use flagme_iam::audit::AuditApi;
use flagme_iam::auth::{Account, Auth, AuthError, Ceremony, SignedIn};
use flagme_iam::bootstrap::{self, Bootstrap, BootstrapError};
use flagme_iam::service::AuthApi;
use flagme_iam::{SERVICE, migrator, probe};
use service_core::caller::Denied;
use service_core::client::channel;
use service_core::contracts::common::v1::{AnonymousPrincipal, principal::Kind};
use service_core::contracts::iam::v1::audit_service_server::AuditService as _;
use service_core::contracts::iam::v1::auth_service_server::AuthService as _;
use service_core::contracts::iam::v1::{
    AckEventsRequest, AuditEventKind, ListAccountsResponse, ListEventsRequest, ListEventsResponse,
    ResolveSessionRequest,
};
use service_core::contracts::webauthn::v1::webauthn_service_server::{
    WebauthnService, WebauthnServiceServer,
};
use service_core::contracts::webauthn::v1::{
    FinishAuthenticationRequest, FinishAuthenticationResponse, FinishRegistrationRequest,
    FinishRegistrationResponse, StartAuthenticationRequest, StartAuthenticationResponse,
    StartRegistrationRequest, StartRegistrationResponse,
};
use service_core::contracts::{Permission, Role};
use service_core::db::{self, Access, DbError, TestSettings};
use service_core::{context, settings};
use sqlx::{Connection as _, Executor as _, PgConnection, PgPool};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

const DATABASE: &str = "flagme_test";
/// Hält parallele Testläufe auseinander, auch von mehreren Rechnern.
const TEST_LOCK: i64 = 0x666c_6167_6d65_7e57;

/// webauthn-Ersatz: Der Passkey ist nur sein Zähler. Eine Antwort gilt, wenn sie den
/// Zwischenstand wiederholt und der Zähler steigt. Die echte Prüfung testet flagme-webauthn.
#[derive(Default)]
struct FakeWebauthn {
    starts: Mutex<u64>,
}

impl FakeWebauthn {
    fn next_state(&self, kind: &str) -> String {
        let mut starts = self.starts.lock().unwrap();
        *starts += 1;
        format!("{kind}-{starts}")
    }
}

fn field(json: &str, name: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    value[name].as_str().unwrap_or_default().to_owned()
}

fn check(condition: bool) -> Result<(), Status> {
    condition
        .then_some(())
        .ok_or_else(|| Status::invalid_argument("abgewiesen"))
}

#[tonic::async_trait]
impl WebauthnService for FakeWebauthn {
    async fn start_registration(
        &self,
        r: Request<StartRegistrationRequest>,
    ) -> Result<Response<StartRegistrationResponse>, Status> {
        assert!(Uuid::parse_str(&r.into_inner().user_id).is_ok());
        let state = self.next_state("setup");
        Ok(Response::new(StartRegistrationResponse {
            options_json: serde_json::json!({ "state": state }).to_string(),
            state: state.into(),
        }))
    }
    async fn finish_registration(
        &self,
        r: Request<FinishRegistrationRequest>,
    ) -> Result<Response<FinishRegistrationResponse>, Status> {
        let r = r.into_inner();
        check(field(&r.response_json, "state").as_bytes() == r.state)?;
        Ok(Response::new(FinishRegistrationResponse {
            credential_id: B64.decode(field(&r.response_json, "rawId")).unwrap(),
            credential: field(&r.response_json, "counter").into(),
        }))
    }
    async fn start_authentication(
        &self,
        _: Request<StartAuthenticationRequest>,
    ) -> Result<Response<StartAuthenticationResponse>, Status> {
        let state = self.next_state("login");
        Ok(Response::new(StartAuthenticationResponse {
            options_json: serde_json::json!({ "state": state }).to_string(),
            state: state.into(),
        }))
    }
    async fn finish_authentication(
        &self,
        r: Request<FinishAuthenticationRequest>,
    ) -> Result<Response<FinishAuthenticationResponse>, Status> {
        let r = r.into_inner();
        check(field(&r.response_json, "state").as_bytes() == r.state)?;
        let counter = field(&r.response_json, "counter");
        let stored: u64 = String::from_utf8(r.credential).unwrap().parse().unwrap();
        check(counter.parse::<u64>().unwrap() > stored)?;
        Ok(Response::new(FinishAuthenticationResponse {
            credential: counter.into(),
        }))
    }
}

struct World {
    owner: PgConnection,
    app: PgPool,
    auth: Auth,
    webauthn: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

/// Bricht ab, bevor eine andere Datenbank als `flagme_test` auch nur berührt wird.
fn guard(access: &Access) {
    assert_eq!(access.db.database, DATABASE, "nur gegen {DATABASE}");
}

async fn world() -> World {
    let root = std::env::var("FLAGME_DEV_DIR").expect("Aufruf über deploy/dev/flagme test-db");
    std::env::set_current_dir(&root).unwrap();
    let settings: TestSettings = settings::read(Path::new("config/iam-test.json")).unwrap();
    guard(&settings.app);
    guard(&settings.owner);
    let mut owner =
        PgConnection::connect_with(&settings.owner.connect_options(SERVICE, "iam-test").unwrap())
            .await
            .unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert_eq!(database, DATABASE);
    // Gilt bis zum Ende der Verbindung: Die Tests laufen nacheinander.
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(TEST_LOCK)
        .execute(&mut owner)
        .await
        .unwrap();
    owner
        .execute(
            "DROP TABLE IF EXISTS iam.audit_outbox, iam.sessions, iam.ceremonies, iam.passkeys,
             iam.setup_links, iam.accounts, iam._sqlx_migrations",
        )
        .await
        .unwrap();
    migrator().run(&mut owner).await.unwrap();

    let app = db::pool(settings.app.connect_options(SERVICE, "iam-test").unwrap());
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("webauthn.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let webauthn = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(WebauthnServiceServer::new(FakeWebauthn::default()))
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await
            .unwrap();
    });
    World {
        owner,
        auth: Auth::new(app.clone(), channel(socket, "iam")),
        app,
        webauthn,
        _dir: dir,
    }
}

fn answer(ceremony: &Ceremony, key: u8, counter: u64) -> String {
    serde_json::json!({
        "rawId": B64.encode([key; 16]),
        "state": field(&ceremony.options_json, "state"),
        "counter": counter.to_string(),
    })
    .to_string()
}

impl World {
    async fn bootstrap(&self) -> Bootstrap {
        bootstrap::run(&self.app, "admin").await.unwrap()
    }

    async fn start_setup(&self, link: &Bootstrap) -> Result<Ceremony, AuthError> {
        self.auth.start_setup(link.link_token.expose()).await
    }

    async fn set_up(&self) -> (Bootstrap, SignedIn) {
        let link = self.bootstrap().await;
        let ceremony = self.start_setup(&link).await.unwrap();
        let signed_in = self
            .auth
            .finish_setup(ceremony.id, answer(&ceremony, 1, 1))
            .await
            .unwrap();
        (link, signed_in)
    }

    async fn log_in(&self, key: u8, counter: u64) -> Result<SignedIn, AuthError> {
        let ceremony = self.auth.start_login().await.unwrap();
        self.auth
            .finish_login(ceremony.id, answer(&ceremony, key, counter))
            .await
    }

    async fn sql(&mut self, sql: &'static str) {
        self.owner.execute(sql).await.unwrap();
    }

    async fn count(&mut self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(&mut self.owner)
            .await
            .unwrap()
    }

    /// Vorgemerkte Ereignisse der Reihe nach, wie die api sie sieht.
    async fn listed(&self) -> ListEventsResponse {
        AuditApi(self.app.clone())
            .list_events(Request::new(ListEventsRequest {}))
            .await
            .unwrap()
            .into_inner()
    }

    async fn events(&self) -> Vec<Seen> {
        let listed = self.listed().await;
        assert!(!listed.has_more);
        listed
            .events
            .iter()
            .map(|e| {
                let request = e.request_id.as_deref().map(|id| id.parse().unwrap());
                (e.kind(), e.account_id.parse().unwrap(), request)
            })
            .collect()
    }

    async fn ack(&self, ids: Vec<String>) -> Result<(), Status> {
        AuditApi(self.app.clone())
            .ack_events(Request::new(AckEventsRequest { ids }))
            .await
            .map(|_| ())
    }

    /// Der Principal, wie ihn die api für diese Session bekommt.
    async fn principal(&self, session: &SignedIn) -> Kind {
        AuthApi(self.auth.clone())
            .resolve_session(Request::new(ResolveSessionRequest {
                session_token: session.session.expose().to_owned(),
            }))
            .await
            .unwrap()
            .into_inner()
            .principal
            .and_then(|p| p.kind)
            .unwrap()
    }

    /// Eine Anfrage der Session nach der Kontenliste, die Rolle wird dabei neu gelesen.
    async fn list(&self, session: &SignedIn) -> Result<ListAccountsResponse, AuthError> {
        let principal = self.principal(session).await;
        Accounts(self.app.clone()).list(&principal, 50, 0).await
    }

    async fn resolves(&self, session: &SignedIn) -> bool {
        match self.auth.resolve_session(session.session.expose()).await {
            Ok(account) => {
                assert_eq!(account, session.account);
                true
            }
            Err(AuthError::Unauthenticated) => false,
            Err(error) => panic!("{error}"),
        }
    }
}

/// Alle Migrationen bis zu dieser Version, wie sie ein älterer Stand hinterlassen hat.
async fn migrate_to(owner: &mut PgConnection, version: i64) {
    migrator().run_to(version, owner).await.unwrap();
}

/// Art, Konto und Request-ID eines Ereignisses.
type Seen = (AuditEventKind, Uuid, Option<Uuid>);

/// Führt `work` wie die Schicht vor dem Service unter einer eigenen Request-ID aus.
async fn requested<F: Future>(work: F) -> (Uuid, F::Output) {
    let id = Uuid::now_v7();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    (id, context::scope(id, deadline, work).await)
}

macro_rules! assert_error {
    ($result:expr, $variant:pat) => {
        match $result {
            Err($variant) => {}
            Err(other) => panic!("anderer Fehler: {other}"),
            Ok(_) => panic!("hätte scheitern müssen"),
        }
    };
}

/// Hinterlässt eine leere Datenbank; der Chrome-Durchlauf beginnt damit.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_fresh_schema_is_empty() {
    let mut w = world().await;
    assert!(probe::check(&w.app).await.is_ok());
    assert_eq!(w.count("SELECT count(*) FROM iam.accounts").await, 0);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn bootstrap_creates_one_admin_and_replaces_open_links() {
    let mut w = world().await;
    let first = w.bootstrap().await;
    assert!(first.created);
    let second = bootstrap::run(&w.app, "anderer").await.unwrap();
    assert!(!second.created);
    assert_eq!(second.user_name, "admin");
    assert_error!(w.start_setup(&first).await, AuthError::LinkInvalid);
    assert!(w.start_setup(&second).await.is_ok());
    assert_eq!(w.count("SELECT count(*) FROM iam.accounts").await, 1);
    let lifetime =
        "SELECT extract(epoch FROM max(expires_at - created_at))::bigint FROM iam.setup_links";
    assert_eq!(w.count(lifetime).await, 24 * 60 * 60);
    for name in ["", "Admin", "a b", "ä", &"a".repeat(65)] {
        assert_error!(bootstrap::run(&w.app, name).await, BootstrapError::UserName);
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn parallel_bootstraps_leave_one_account_and_one_open_link() {
    let mut w = world().await;
    let (a, b, c) = tokio::join!(w.bootstrap(), w.bootstrap(), w.bootstrap());
    assert_eq!([&a, &b, &c].iter().filter(|x| x.created).count(), 1);
    let mut open = 0;
    for link in [&a, &b, &c] {
        open += u32::from(w.start_setup(link).await.is_ok());
    }
    assert_eq!(open, 1);
    assert_eq!(w.count("SELECT count(*) FROM iam.accounts").await, 1);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn setup_uses_up_the_link_and_signs_in() {
    let mut w = world().await;
    let (link, session) = w.set_up().await;
    assert!(w.resolves(&session).await);
    assert_error!(w.start_setup(&link).await, AuthError::LinkInvalid);
    assert_error!(
        bootstrap::run(&w.app, "admin").await,
        BootstrapError::AlreadySetUp
    );
    assert_eq!(w.count("SELECT count(*) FROM iam.setup_links").await, 1);
    assert_eq!(w.count("SELECT count(*) FROM iam.ceremonies").await, 0);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn invalid_links_look_the_same() {
    let mut w = world().await;
    let link = w.bootstrap().await;
    let ceremony = w.start_setup(&link).await.unwrap();
    w.sql("UPDATE iam.setup_links SET expires_at = now()").await;
    assert_error!(w.start_setup(&link).await, AuthError::LinkInvalid);
    // Auch ein schon begonnener Vorgang endet mit dem Link.
    assert_error!(
        w.auth
            .finish_setup(ceremony.id, answer(&ceremony, 1, 1))
            .await,
        AuthError::Rejected
    );
    for unknown in [B64.encode([7; 32]), String::new(), "x".into()] {
        assert_error!(w.auth.start_setup(&unknown).await, AuthError::LinkInvalid);
    }
    assert_eq!(w.count("SELECT count(*) FROM iam.passkeys").await, 0);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn an_aborted_setup_can_start_again() {
    let w = world().await;
    let link = w.bootstrap().await;
    let first = w.start_setup(&link).await.unwrap();
    let second = w.start_setup(&link).await.unwrap();
    assert_error!(
        w.auth.finish_setup(first.id, answer(&first, 1, 1)).await,
        AuthError::Rejected
    );
    // Eine falsche Antwort verbraucht den Zwischenstand, nicht den Link.
    assert_error!(
        w.auth.finish_setup(second.id, answer(&first, 1, 1)).await,
        AuthError::Rejected
    );
    assert_error!(
        w.auth.finish_setup(second.id, answer(&second, 1, 1)).await,
        AuthError::Rejected
    );
    let third = w.start_setup(&link).await.unwrap();
    assert!(
        w.auth
            .finish_setup(third.id, answer(&third, 1, 1))
            .await
            .is_ok()
    );
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_ceremony_counts_once_even_in_parallel() {
    let mut w = world().await;
    let link = w.bootstrap().await;
    let setup = w.start_setup(&link).await.unwrap();
    let finish = || w.auth.finish_setup(setup.id, answer(&setup, 1, 1));
    let results = tokio::join!(finish(), finish(), finish());
    let ok = [&results.0, &results.1, &results.2].map(Result::is_ok);
    assert_eq!(ok.iter().filter(|x| **x).count(), 1);

    let login = w.auth.start_login().await.unwrap();
    let finish = || w.auth.finish_login(login.id, answer(&login, 1, 2));
    let results = tokio::join!(finish(), finish(), finish());
    let ok = [&results.0, &results.1, &results.2].map(Result::is_ok);
    assert_eq!(ok.iter().filter(|x| **x).count(), 1);
    assert_eq!(w.count("SELECT count(*) FROM iam.passkeys").await, 1);
    assert_eq!(w.count("SELECT count(*) FROM iam.sessions").await, 2);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn login_stores_the_counter_and_rejects_replays() {
    let mut w = world().await;
    w.set_up().await;
    let session = w.log_in(1, 5).await.unwrap();
    assert!(w.resolves(&session).await);
    let stored = "SELECT convert_from(credential, 'UTF8')::bigint FROM iam.passkeys";
    assert_eq!(w.count(stored).await, 5);
    assert_error!(w.log_in(1, 5).await, AuthError::Rejected);
    assert_error!(w.log_in(2, 9).await, AuthError::Rejected);
    assert_eq!(w.count(stored).await, 5);
    assert_eq!(w.count("SELECT count(*) FROM iam.sessions").await, 2);

    let login = w.auth.start_login().await.unwrap();
    w.sql("UPDATE iam.ceremonies SET expires_at = now()").await;
    assert_error!(
        w.auth.finish_login(login.id, answer(&login, 1, 6)).await,
        AuthError::Rejected
    );
}

/// Zwei Vorgänge, dieselbe Zählerstellung: Nur einer darf gewinnen.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn parallel_logins_cannot_reuse_a_counter() {
    let mut w = world().await;
    w.set_up().await;
    for counter in 2..12 {
        let (a, b) = tokio::join!(w.log_in(1, counter), w.log_in(1, counter));
        assert_eq!(u8::from(a.is_ok()) + u8::from(b.is_ok()), 1);
    }
    assert_eq!(w.count("SELECT count(*) FROM iam.sessions").await, 11);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn setup_and_login_ceremonies_do_not_mix() {
    let w = world().await;
    let link = w.bootstrap().await;
    let setup = w.start_setup(&link).await.unwrap();
    let login = w.auth.start_login().await.unwrap();
    assert_error!(
        w.auth.finish_login(setup.id, answer(&setup, 1, 1)).await,
        AuthError::Rejected
    );
    assert_error!(
        w.auth.finish_setup(login.id, answer(&login, 1, 1)).await,
        AuthError::Rejected
    );
    // Der verwechselte Aufruf hat den richtigen Vorgang nicht verbraucht.
    assert!(
        w.auth
            .finish_setup(setup.id, answer(&setup, 1, 1))
            .await
            .is_ok()
    );
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn sessions_end_by_logout_idle_time_age_and_status() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("UPDATE iam.sessions SET last_used_at = now() - interval '6 days 23 hours'")
        .await;
    assert!(w.resolves(&session).await);
    // Die Nutzung eben hat die Frist verlängert.
    let recent =
        "SELECT count(*) FROM iam.sessions WHERE last_used_at > now() - interval '1 minute'";
    assert_eq!(w.count(recent).await, 1);
    w.sql("UPDATE iam.sessions SET last_used_at = now() - interval '7 days'")
        .await;
    assert!(!w.resolves(&session).await);
    w.sql("UPDATE iam.sessions SET last_used_at = now(), created_at = now() - interval '30 days'")
        .await;
    assert!(!w.resolves(&session).await);
    w.auth.start_login().await.unwrap();
    w.sql("UPDATE iam.ceremonies SET expires_at = now()").await;
    w.auth.purge().await.unwrap();
    let left = "SELECT (SELECT count(*) FROM iam.sessions) + (SELECT count(*) FROM iam.ceremonies)";
    assert_eq!(w.count(left).await, 0);

    let session = w.log_in(1, 2).await.unwrap();
    let other = w.log_in(1, 3).await.unwrap();
    w.auth.purge().await.unwrap();
    w.auth.logout(session.session.expose()).await.unwrap();
    w.auth.logout(session.session.expose()).await.unwrap();
    w.auth.logout("unbekannt").await.unwrap();
    assert!(!w.resolves(&session).await);
    assert!(w.resolves(&other).await);

    w.sql("UPDATE iam.accounts SET status = 'disabled'").await;
    assert!(!w.resolves(&other).await);
    assert_error!(w.log_in(1, 4).await, AuthError::Rejected);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn no_token_is_stored_in_plain_text() {
    let mut w = world().await;
    let (link, session) = w.set_up().await;
    let mut dump = String::new();
    for table in [
        "accounts",
        "setup_links",
        "passkeys",
        "ceremonies",
        "sessions",
        "audit_outbox",
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT t::text FROM iam.{table} t"
        )))
        .fetch_all(&mut w.owner)
        .await
        .unwrap();
        dump.extend(rows);
    }
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for token in [link.link_token, session.session] {
        assert!(dump.contains(&hex(&token.hash())), "Gegenprobe");
        let text = token.expose();
        assert!(!dump.contains(text));
        assert!(!dump.contains(&hex(text.as_bytes())));
        assert!(!dump.contains(&hex(&B64.decode(text).unwrap())));
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn without_webauthn_nothing_is_used_up() {
    let mut w = world().await;
    let link = w.bootstrap().await;
    w.webauthn.abort();
    let _ = (&mut w.webauthn).await;
    assert_error!(w.start_setup(&link).await, AuthError::Webauthn(_));
    assert_error!(w.auth.start_login().await, AuthError::Webauthn(_));
    assert_eq!(
        w.count("SELECT count(*) FROM iam.setup_links WHERE used_at IS NULL")
            .await,
        1
    );
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn the_service_role_cannot_change_accounts_or_schema() {
    let w = world().await;
    for sql in [
        "UPDATE iam.accounts SET status = 'active'",
        "UPDATE iam.accounts SET role = 'admin'",
        "DELETE FROM iam.accounts",
        "DELETE FROM iam.passkeys",
        "UPDATE iam.setup_links SET expires_at = now()",
        "UPDATE iam.audit_outbox SET kind = 'signed_in'",
        "INSERT INTO iam.audit_outbox (kind, account_id, occurred_at)
         VALUES ('signed_in', uuidv7(), now())",
        "CREATE TABLE iam.probe ()",
    ] {
        let error = w.app.execute(sql).await.unwrap_err();
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("42501"), "{sql}");
    }
}

/// Eine gesperrte Tabelle: Die Abfrage endet mit der Zeit des Aufrufs, nicht später.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn queries_end_with_the_call() {
    let mut w = world().await;
    w.sql("BEGIN").await;
    w.sql("LOCK TABLE iam.sessions").await;
    let token = B64.encode([7; 32]);
    let auth = w.auth.clone();
    let resolve = || context::limit(Duration::from_secs(1), auth.resolve_session(&token));
    let started = Instant::now();
    assert_error!(resolve().await, AuthError::Deadline);
    // Hier bricht niemand von außen ab: Es war `statement_timeout`.
    let elapsed = started.elapsed();
    assert!(elapsed > Duration::from_millis(500), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    w.sql("ROLLBACK").await;

    // Die Grenze gilt nur in ihrer Transaktion und bleibt nicht an der Verbindung.
    assert_error!(resolve().await, AuthError::Unauthenticated);
    let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(&w.app)
        .await
        .unwrap();
    assert_eq!(timeout, "0");
}

/// Jede Anweisung bleibt im Limit, erst zusammen überschreiten sie es.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn several_statements_together_end_with_the_call() {
    let mut w = world().await;
    let app = w.app.clone();
    let started = Instant::now();
    let failed = context::limit(Duration::from_secs(1), async {
        let mut tx = db::begin(&app).await.unwrap();
        let mut done = 0;
        loop {
            let slept = sqlx::query("SELECT pg_advisory_xact_lock(7), pg_sleep(0.4)")
                .execute(&mut *tx)
                .await;
            match slept {
                Ok(_) => done += 1,
                // Die Transaktion fällt erst hier; beendet hat sie schon PostgreSQL.
                Err(error) => break (done, DbError::from(error)),
            }
            assert!(done < 10, "ohne Grenze");
        }
    })
    .await;
    assert_eq!(failed, (2, DbError::Deadline));
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");

    // Sperre und Verbindung sind wieder frei.
    let free = "SELECT pg_try_advisory_lock(7)::int::bigint";
    assert_eq!(w.count(free).await, 1);
    assert!(probe::check(&w.app).await.is_ok());
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn every_change_leaves_its_event() {
    use AuditEventKind::{Bootstrap, PasskeyRegistered, SignedIn, SignedOut};
    let mut w = world().await;
    let (setup, (_, first)) = requested(w.set_up()).await;
    let account = first.account.id;
    let expected = [
        (Bootstrap, account, Some(setup)),
        (PasskeyRegistered, account, Some(setup)),
        (SignedIn, account, Some(setup)),
    ];
    assert_eq!(w.events().await, expected);
    w.sql("DELETE FROM iam.audit_outbox").await;

    let (login, second) = requested(w.log_in(1, 2)).await;
    let second = second.unwrap();
    let (logout, done) = requested(w.auth.logout(second.session.expose())).await;
    done.unwrap();
    assert_eq!(
        w.events().await,
        [
            (SignedIn, account, Some(login)),
            (SignedOut, account, Some(logout)),
        ]
    );
    // Die Zeit ist die der Änderung, genau auf die Mikrosekunde.
    w.sql("DELETE FROM iam.audit_outbox").await;
    w.sql("DELETE FROM iam.sessions").await;
    w.log_in(1, 3).await.unwrap();
    let created = "SELECT (extract(epoch FROM created_at) * 1000000)::bigint FROM iam.sessions";
    let created = w.count(created).await;
    assert_eq!(w.listed().await.events[0].occurred_at_micros, created);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn bootstrap_events_have_no_request() {
    let mut w = world().await;
    w.bootstrap().await;
    w.bootstrap().await;
    let account: Uuid = sqlx::query_scalar("SELECT id FROM iam.accounts")
        .fetch_one(&mut w.owner)
        .await
        .unwrap();
    let event = (AuditEventKind::Bootstrap, account, None);
    assert_eq!(w.events().await, [event, event]);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn rejected_changes_leave_no_event() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("DELETE FROM iam.audit_outbox").await;
    assert_error!(
        bootstrap::run(&w.app, "admin").await,
        BootstrapError::AlreadySetUp
    );
    assert_error!(w.log_in(1, 1).await, AuthError::Rejected);
    assert_error!(w.log_in(2, 9).await, AuthError::Rejected);

    // Abmelden ohne gültige Session gelingt, ist aber keine Abmeldung.
    for unknown in [B64.encode([7; 32]), String::new(), "x".into()] {
        w.auth.logout(&unknown).await.unwrap();
    }
    let mut expired = session;
    for (counter, sql) in [
        (
            2,
            "UPDATE iam.sessions SET last_used_at = now() - interval '7 days'",
        ),
        (
            3,
            "UPDATE iam.sessions SET created_at = now() - interval '30 days'",
        ),
        (4, "UPDATE iam.accounts SET status = 'disabled'"),
    ] {
        w.sql(sql).await;
        w.auth.logout(expired.session.expose()).await.unwrap();
        assert_eq!(w.count("SELECT count(*) FROM iam.sessions").await, 0);
        assert_eq!(w.events().await, [], "{sql}");
        w.sql("UPDATE iam.accounts SET status = 'active'").await;
        expired = w.log_in(1, counter).await.unwrap();
        w.sql("DELETE FROM iam.audit_outbox").await;
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn parallel_logouts_are_one_event() {
    let mut w = world().await;
    let (_, mut session) = w.set_up().await;
    for counter in 2..12 {
        w.sql("DELETE FROM iam.audit_outbox").await;
        let logout = || w.auth.logout(session.session.expose());
        let (a, b, c) = tokio::join!(logout(), logout(), logout());
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        let kinds: Vec<_> = w.events().await.iter().map(|e| e.0).collect();
        assert_eq!(kinds, [AuditEventKind::SignedOut]);
        session = w.log_in(1, counter).await.unwrap();
    }
}

/// Lässt sich das Ereignis nicht vormerken, gilt auch die Änderung nicht.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_change_without_its_event_does_not_happen() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("REVOKE INSERT (kind, account_id, request_id) ON iam.audit_outbox FROM iam_app")
        .await;
    assert_error!(w.log_in(1, 2).await, AuthError::Database(_));
    assert_error!(
        w.auth.logout(session.session.expose()).await,
        AuthError::Database(_)
    );
    assert!(w.resolves(&session).await);
    assert_eq!(w.count("SELECT count(*) FROM iam.sessions").await, 1);
    assert_eq!(
        w.count("SELECT convert_from(credential, 'UTF8')::bigint FROM iam.passkeys")
            .await,
        1
    );
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn events_wait_until_they_are_acknowledged() {
    let mut w = world().await;
    w.sql(
        "INSERT INTO iam.audit_outbox (kind, account_id, occurred_at)
         SELECT 'signed_in', uuidv7(), timestamptz 'epoch' + n * interval '1 second'
         FROM generate_series(1, 101) n",
    )
    .await;
    let first = w.listed().await;
    assert_eq!((first.events.len(), first.has_more), (100, true));
    let seconds: Vec<_> = first
        .events
        .iter()
        .map(|e| e.occurred_at_micros / 1_000_000)
        .collect();
    assert_eq!(seconds, (1..=100).collect::<Vec<_>>(), "älteste zuerst");
    assert_eq!(w.listed().await, first, "ohne Quittung kommt dasselbe");

    let mut ids: Vec<String> = first.events.into_iter().map(|e| e.id).collect();
    let mut broken = ids.clone();
    broken.push("x".into());
    let refused = w.ack(broken).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert_eq!(w.count("SELECT count(*) FROM iam.audit_outbox").await, 101);

    ids.push(Uuid::now_v7().to_string());
    w.ack(ids.clone()).await.unwrap();
    w.ack(ids).await.unwrap();
    let rest = w.listed().await;
    assert_eq!((rest.events.len(), rest.has_more), (1, false));
    assert_eq!(rest.events[0].occurred_at_micros, 101_000_000);
}

fn missing(account: Option<Uuid>) -> Denied {
    Denied {
        account,
        permission: Permission::UserRead,
    }
}

fn denied(result: Result<ListAccountsResponse, AuthError>) -> Denied {
    match result {
        Err(AuthError::Denied(denied)) => denied,
        Err(other) => panic!("anderer Fehler: {other}"),
        Ok(_) => panic!("hätte scheitern müssen"),
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn the_admin_lists_accounts_without_an_event() {
    let mut w = world().await;
    let (_, admin) = w.set_up().await;
    assert_eq!(admin.account.role, Some(Role::Admin));
    w.sql(
        "INSERT INTO iam.accounts (user_name, display_name, status, role) VALUES
         ('zoe', 'Zoë', 'locked', 'editor'), ('ben', 'Ben', 'disabled', 'viewer')",
    )
    .await;
    w.sql("DELETE FROM iam.audit_outbox").await;
    let listed = w.list(&admin).await.unwrap();
    let seen: Vec<_> = listed
        .accounts
        .iter()
        .map(|a| [&a.user_name, &a.display_name, &a.status, &a.role].map(String::as_str))
        .collect();
    assert_eq!(
        seen,
        [
            ["admin", "admin", "active", "admin"],
            ["ben", "Ben", "disabled", "viewer"],
            ["zoe", "Zoë", "locked", "editor"],
        ]
    );
    assert_eq!(listed.accounts[0].id, admin.account.id.to_string());
    assert_eq!(listed.total, 3);

    // Die Gesamtzahl gilt für alle Konten, auch hinter dem Ende.
    let principal = w.principal(&admin).await;
    let accounts = Accounts(w.app.clone());
    for (limit, offset, names) in [(1, 1, &["ben"][..]), (100, 2, &["zoe"]), (1, u32::MAX, &[])] {
        let page = accounts.list(&principal, limit, offset).await.unwrap();
        let found: Vec<&str> = page.accounts.iter().map(|a| a.user_name.as_str()).collect();
        assert_eq!((found.as_slice(), page.total), (names, 3));
    }
    for limit in [0, 101] {
        assert_error!(
            accounts.list(&principal, limit, 0).await,
            AuthError::Rejected
        );
    }
    assert_eq!(w.events().await, []);
}

/// Die Session läuft weiter, nur die Rolle wechselt: Es zählt immer die aktuelle.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_changed_role_counts_from_the_next_request() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let account = session.account.id;
    // Eine Rolle, die dieser Stand nicht kennt, etwa aus einem neueren Schema.
    w.sql("ALTER TABLE iam.accounts DROP CONSTRAINT accounts_role_check")
        .await;
    for sql in [
        "UPDATE iam.accounts SET role = 'viewer'",
        "UPDATE iam.accounts SET role = 'editor'",
        "UPDATE iam.accounts SET role = 'gast'",
    ] {
        w.sql("UPDATE iam.accounts SET role = 'admin'").await;
        w.sql("DELETE FROM iam.audit_outbox").await;
        assert!(w.list(&session).await.is_ok());
        w.sql(sql).await;
        let (request, refused) = requested(w.list(&session)).await;
        assert_eq!(denied(refused), missing(Some(account)), "{sql}");
        let event = (AuditEventKind::ActionDenied, account, Some(request));
        assert_eq!(w.events().await, [event], "{sql}");
        let listed = w.listed().await;
        assert_eq!(listed.events[0].permission.as_deref(), Some("user.read"));
    }
    // Auch eine neue Anmeldung bekommt nur die aktuelle Rolle.
    assert_eq!(w.log_in(1, 2).await.unwrap().account.role, None);
    w.sql("UPDATE iam.accounts SET role = 'viewer'").await;
    let viewer = w.log_in(1, 3).await.unwrap().account;
    assert_eq!(viewer.role, Some(Role::Viewer));
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn without_an_account_there_is_no_event() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("DELETE FROM iam.audit_outbox").await;
    let anonymous = Kind::Anonymous(AnonymousPrincipal::default());
    let refused = Accounts(w.app.clone()).list(&anonymous, 50, 0).await;
    assert_eq!(denied(refused), missing(None));
    w.sql("DELETE FROM iam.sessions").await;
    assert!(!w.resolves(&session).await);
    assert_eq!(w.events().await, []);
}

/// Lässt sich die Ablehnung nicht vormerken, ist sie ein Datenbankfehler, und Daten gibt
/// es trotzdem nicht.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_denial_without_its_event_is_a_failure() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("UPDATE iam.accounts SET role = 'viewer'").await;
    w.sql("REVOKE INSERT (permission) ON iam.audit_outbox FROM iam_app")
        .await;
    assert_error!(w.list(&session).await, AuthError::Database(_));
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn only_denials_name_a_permission() {
    let mut w = world().await;
    w.set_up().await;
    let listed = w.listed().await;
    assert_eq!(listed.events.len(), 3);
    assert!(listed.events.iter().all(|e| e.permission.is_none()));
    for sql in [
        "INSERT INTO iam.audit_outbox (kind, account_id) VALUES ('action_denied', uuidv7())",
        "INSERT INTO iam.audit_outbox (kind, account_id, permission)
         VALUES ('signed_in', uuidv7(), 'user.read')",
        "INSERT INTO iam.accounts (user_name, display_name, role) VALUES ('x', 'x', 'root')",
    ] {
        let error = w.owner.execute(sql).await.unwrap_err();
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("23514"), "{sql}");
    }
}

/// Der vor den Rollen angelegte Admin behält Passkey und Session und darf alles.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn the_first_admin_from_before_roles_becomes_admin() {
    let mut w = world().await;
    w.sql(
        "DROP TABLE iam.audit_outbox, iam.sessions, iam.ceremonies, iam.passkeys,
         iam.setup_links, iam.accounts, iam._sqlx_migrations",
    )
    .await;
    migrate_to(&mut w.owner, 3).await;
    // Wie ein älterer Stand: ohne Rolle. Der Passkey ist der des Ersatzes für webauthn.
    w.sql(
        "INSERT INTO iam.accounts (user_name, display_name, is_bootstrap_admin)
         VALUES ('admin', 'admin', true), ('ben', 'ben', false)",
    )
    .await;
    w.sql(
        "INSERT INTO iam.passkeys (account_id, credential_id, credential)
         SELECT id, decode(repeat('01', 16), 'hex'), '1' FROM iam.accounts WHERE is_bootstrap_admin",
    )
    .await;
    migrator().run(&mut w.owner).await.unwrap();
    // Der ältere Stand kann auch danach noch Konten anlegen.
    w.sql("INSERT INTO iam.accounts (user_name, display_name) VALUES ('eva', 'eva')")
        .await;

    let admin = w.log_in(1, 2).await.unwrap();
    let listed = w.list(&admin).await.unwrap();
    let roles: Vec<_> = listed
        .accounts
        .iter()
        .map(|a| (a.user_name.as_str(), a.role.as_str()))
        .collect();
    assert_eq!(
        roles,
        [("admin", "admin"), ("ben", "viewer"), ("eva", "viewer")]
    );
    let resolved: Account = w
        .auth
        .resolve_session(admin.session.expose())
        .await
        .unwrap();
    assert_eq!(resolved.role, Some(Role::Admin));
}
