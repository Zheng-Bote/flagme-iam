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
use flagme_iam::link::SetupPage;
use flagme_iam::service::AuthApi;
use flagme_iam::totp::TotpSetup;
use flagme_iam::{SERVICE, migrator, probe};
use service_core::caller::Denied;
use service_core::client::channel;
use service_core::contracts::common::v1::{AnonymousPrincipal, principal::Kind};
use service_core::contracts::iam::v1::audit_service_server::AuditService as _;
use service_core::contracts::iam::v1::auth_service_server::AuthService as _;
use service_core::contracts::iam::v1::{
    AckEventsRequest, AuditEventKind, CreateAccountRequest, CreateAccountResponse, GroupSelection,
    ListAccountsResponse, ListEventsRequest, ListEventsResponse, LoginWithTotpRequest,
    ResetFactorsResponse, ResolveSessionRequest, UpdateAccountRequest,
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
use service_core::secrets::Key;
use service_core::{context, settings};
use sqlx::{Connection as _, Executor as _, PgConnection, PgPool};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use totp_rs::{Builder, Secret, Totp};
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
            "DROP TABLE IF EXISTS iam.totp, iam.audit_outbox, iam.sessions, iam.ceremonies, iam.passkeys,
             iam.setup_links, iam.group_members, iam.groups, iam.accounts, iam._sqlx_migrations",
        )
        .await
        .unwrap();
    migrator().run(&mut owner).await.unwrap();

    let app = db::pool(settings.app.connect_options(SERVICE, "iam-test").unwrap());
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("webauthn.sock");
    let totp_key = new_key(&dir.path().join("totp-key"));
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
        auth: Auth::new(app.clone(), channel(socket, "iam"), totp_key),
        app,
        webauthn,
        _dir: dir,
    }
}

fn new_key(path: &Path) -> Key {
    Key::create(path, "k1").unwrap();
    Key::read(path).unwrap()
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

    fn accounts(&self) -> Accounts {
        let page = SetupPage::new("http://localhost:4200").unwrap();
        Accounts::new(self.app.clone(), page)
    }

    /// Eine Anfrage der Session nach der Kontenliste, die Rolle wird dabei neu gelesen.
    async fn list(&self, session: &SignedIn) -> Result<ListAccountsResponse, AuthError> {
        let principal = self.principal(session).await;
        self.accounts().list(&principal, 50, 0).await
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
        "groups",
        "group_members",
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
async fn the_service_role_changes_only_role_and_status_of_accounts() {
    let w = world().await;
    for sql in [
        "UPDATE iam.accounts SET user_name = 'x'",
        "UPDATE iam.accounts SET display_name = 'x'",
        "UPDATE iam.accounts SET is_bootstrap_admin = true",
        "DELETE FROM iam.accounts",
        "UPDATE iam.groups SET name = 'x'",
        "DELETE FROM iam.groups",
        "INSERT INTO iam.groups (id, name) VALUES (uuidv7(), 'x')",
        "UPDATE iam.group_members SET group_id = uuidv7()",
        "UPDATE iam.setup_links SET expires_at = now()",
        "UPDATE iam.totp SET secret = ''",
        "UPDATE iam.totp SET key_id = 'x'",
        "UPDATE iam.totp SET account_id = uuidv7()",
        "UPDATE iam.totp SET created_at = now()",
        "INSERT INTO iam.totp (account_id, key_id, secret, confirmed_at, last_step)
         VALUES (uuidv7(), 'k1', '', now(), 1)",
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
    let accounts = w.accounts();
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
    let refused = w.accounts().list(&anonymous, 50, 0).await;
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
        "DROP TABLE iam.totp, iam.audit_outbox, iam.sessions, iam.ceremonies, iam.passkeys,
         iam.setup_links, iam.group_members, iam.groups, iam.accounts, iam._sqlx_migrations",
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

/// Ein eingerichtetes Mitglied neben dem Admin.
struct Member {
    id: String,
    session: SignedIn,
}

fn new_account(name: &str, role: &str, groups: &[&str]) -> CreateAccountRequest {
    CreateAccountRequest {
        principal: None,
        user_name: name.into(),
        display_name: format!("Konto {name}"),
        role: role.into(),
        group_ids: groups.iter().map(|&g| g.into()).collect(),
    }
}

fn change(id: &str) -> UpdateAccountRequest {
    UpdateAccountRequest {
        account_id: id.into(),
        ..UpdateAccountRequest::default()
    }
}

fn to_role(id: &str, role: &str) -> UpdateAccountRequest {
    UpdateAccountRequest {
        role: Some(role.into()),
        ..change(id)
    }
}

fn to_status(id: &str, status: &str) -> UpdateAccountRequest {
    UpdateAccountRequest {
        status: Some(status.into()),
        ..change(id)
    }
}

fn to_groups(id: &str, groups: &[&str]) -> UpdateAccountRequest {
    UpdateAccountRequest {
        groups: Some(GroupSelection {
            group_ids: groups.iter().map(|&g| g.into()).collect(),
        }),
        ..change(id)
    }
}

fn token_of(url: &str) -> &str {
    url.strip_prefix("http://localhost:4200/setup#token=")
        .unwrap()
}

impl World {
    async fn create(&self, admin: &Kind, name: &str, role: &str) -> CreateAccountResponse {
        self.accounts()
            .create(admin, &new_account(name, role, &[]))
            .await
            .unwrap()
    }

    /// Öffnet den Link und richtet den Passkey `key` ein.
    async fn use_link(&self, url: &str, key: u8) -> Result<SignedIn, AuthError> {
        let ceremony = self.auth.start_setup(token_of(url)).await?;
        self.auth
            .finish_setup(ceremony.id, answer(&ceremony, key, 1))
            .await
    }

    async fn member(&self, admin: &Kind, name: &str, role: &str, key: u8) -> Member {
        let created = self.create(admin, name, role).await;
        let url = created.setup_link.unwrap().url;
        Member {
            id: created.account.unwrap().id,
            session: self.use_link(&url, key).await.unwrap(),
        }
    }

    /// Alles, was eine abgewiesene Änderung nicht anfassen darf.
    async fn state(&mut self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT a::text FROM iam.accounts a UNION ALL SELECT g::text FROM iam.groups g
             UNION ALL SELECT m::text FROM iam.group_members m
             UNION ALL SELECT l::text FROM iam.setup_links l
             UNION ALL SELECT p::text FROM iam.passkeys p UNION ALL SELECT t::text FROM iam.totp t
             UNION ALL SELECT s.id::text FROM iam.sessions s ORDER BY 1",
        )
        .fetch_all(&mut self.owner)
        .await
        .unwrap()
    }

    /// Leert die Outbox und nennt, was darin stand: Art, handelndes und betroffenes Konto,
    /// Gruppe, neuer Wert und Request-ID.
    async fn details(&mut self) -> Vec<Details> {
        let events = self.listed().await.events;
        self.sql("DELETE FROM iam.audit_outbox").await;
        events
            .into_iter()
            .map(|e| Details {
                kind: e.kind(),
                actor: e.account_id,
                target: e.target_account_id,
                group: e.group_id,
                value: e.new_value,
                request: e.request_id,
            })
            .collect()
    }
}

#[derive(Debug, PartialEq)]
struct Details {
    kind: AuditEventKind,
    actor: String,
    target: Option<String>,
    group: Option<String>,
    value: Option<String>,
    request: Option<String>,
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_new_account_gets_a_link_role_and_groups() {
    use AuditEventKind::{AccountCreated, GroupCreated, GroupMemberAdded};
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let actor = session.account.id.to_string();
    let accounts = w.accounts();
    w.details().await;

    let (request, group) = requested(accounts.create_group(&admin, "Familie")).await;
    let group = group.unwrap().id;
    let event =
        |kind, target: Option<&String>, group: Option<&String>, value: Option<&str>, id| Details {
            kind,
            actor: actor.clone(),
            target: target.cloned(),
            group: group.cloned(),
            value: value.map(Into::into),
            request: Some(Uuid::to_string(&id)),
        };
    assert_eq!(
        w.details().await,
        [event(GroupCreated, None, Some(&group), None, request)]
    );

    // Eine doppelt genannte Gruppe zählt einmal.
    let wanted = new_account("eva", "editor", &[&group, &group]);
    let (request, created) = requested(accounts.create(&admin, &wanted)).await;
    let created = created.unwrap();
    let (account, link) = (created.account.unwrap(), created.setup_link.unwrap());
    assert_eq!(
        [
            &account.user_name,
            &account.display_name,
            &account.status,
            &account.role
        ],
        ["eva", "Konto eva", "active", "editor"]
    );
    assert_eq!(
        (&account.group_ids, account.has_passkey),
        (&vec![group.clone()], false)
    );
    assert_eq!(
        w.details().await,
        [
            event(
                AccountCreated,
                Some(&account.id),
                None,
                Some("editor"),
                request
            ),
            event(
                GroupMemberAdded,
                Some(&account.id),
                Some(&group),
                None,
                request
            ),
        ]
    );
    let expires =
        "SELECT (extract(epoch FROM max(expires_at)) * 1000000)::bigint FROM iam.setup_links";
    assert_eq!(w.count(expires).await, link.expires_at_micros);
    let lifetime =
        "SELECT count(*) FROM iam.setup_links WHERE expires_at = created_at + interval '24 hours'";
    assert_eq!(w.count(lifetime).await, 2);
    // Nur der Hash steht in der Datenbank.
    assert!(!w.state().await.concat().contains(token_of(&link.url)));

    let eva = w.use_link(&link.url, 2).await.unwrap();
    assert_eq!(eva.account.id.to_string(), account.id);
    assert_eq!(eva.account.role, Some(Role::Editor));
    let Kind::User(user) = w.principal(&eva).await else {
        panic!("kein Konto");
    };
    assert_eq!(user.group_ids, [group]);
    assert_error!(w.use_link(&link.url, 3).await, AuthError::LinkInvalid);
    assert!(w.log_in(2, 2).await.is_ok());
    let listed = w.list(&session).await.unwrap();
    assert!(listed.accounts.iter().all(|a| a.has_passkey));
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn taken_names_and_invalid_input_change_nothing() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    w.create(&admin, "eva", "viewer").await;
    accounts.create_group(&admin, "Müller").await.unwrap();
    w.details().await;
    let before = w.state().await;

    let eva = new_account("eva", "viewer", &[]);
    let taken = accounts.create(&admin, &eva);
    assert_error!(taken.await, AuthError::UserNameTaken);
    // Groß, klein und zusammengesetzt ist derselbe Name.
    for name in ["Müller", "MÜLLER", "mu\u{308}ller"] {
        assert_error!(
            accounts.create_group(&admin, name).await,
            AuthError::GroupNameTaken
        );
    }
    for name in ["", " Familie", "a\nb", &"a".repeat(101)] {
        assert_error!(
            accounts.create_group(&admin, name).await,
            AuthError::Invalid
        );
    }
    let unknown = Uuid::now_v7().to_string();
    let valid = || new_account("ben", "viewer", &[]);
    let mut nameless = valid();
    nameless.display_name = " ".into();
    for request in [
        new_account("", "viewer", &[]),
        new_account("Ben", "viewer", &[]),
        new_account("ben", "root", &[]),
        new_account("ben", "", &[]),
        new_account("ben", "viewer", &[&unknown]),
        new_account("ben", "viewer", &["x"]),
        nameless,
    ] {
        assert_error!(accounts.create(&admin, &request).await, AuthError::Invalid);
    }
    let id = session.account.id.to_string();
    for request in [
        change(&id),
        to_role(&id, "root"),
        to_status(&id, "gone"),
        to_groups(&id, &[&unknown]),
    ] {
        assert_error!(accounts.update(&admin, &request).await, AuthError::Invalid);
    }
    for id in [unknown.as_str(), "x", ""] {
        assert_error!(
            accounts.update(&admin, &to_role(id, "admin")).await,
            AuthError::AccountNotFound
        );
        assert_error!(
            accounts.renew_link(&admin, id).await,
            AuthError::AccountNotFound
        );
    }
    assert_eq!(w.state().await, before);
    assert_eq!(w.details().await, []);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn groups_are_listed_by_name_in_pages() {
    let w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    for name in ["beta", "Alpha", "Gamma"] {
        accounts.create_group(&admin, name).await.unwrap();
    }
    for (limit, offset, expected) in [
        (100, 0, &["Alpha", "beta", "Gamma"][..]),
        (1, 1, &["beta"]),
        (1, 3, &[]),
    ] {
        let page = accounts.groups(&admin, limit, offset).await.unwrap();
        let names: Vec<&str> = page.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!((names.as_slice(), page.total), (expected, 3));
    }
    for limit in [0, 101] {
        assert_error!(accounts.groups(&admin, limit, 0).await, AuthError::Rejected);
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_change_is_complete_and_repeating_it_is_no_event() {
    use AuditEventKind::{GroupMemberAdded, GroupMemberRemoved, RoleChanged, StatusChanged};
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let a = accounts.create_group(&admin, "A").await.unwrap().id;
    let b = accounts.create_group(&admin, "B").await.unwrap().id;
    let eva = w.member(&admin, "eva", "viewer", 2).await;
    accounts
        .update(&admin, &to_groups(&eva.id, &[&a]))
        .await
        .unwrap();
    w.details().await;

    let request = UpdateAccountRequest {
        role: Some("editor".into()),
        status: Some("locked".into()),
        ..to_groups(&eva.id, &[&b])
    };
    let (id, changed) = requested(accounts.update(&admin, &request)).await;
    let account = changed.unwrap().account.unwrap();
    assert_eq!([&account.role, &account.status], ["editor", "locked"]);
    assert_eq!(
        (&account.group_ids, account.has_passkey),
        (&vec![b.clone()], true)
    );
    let events = w.details().await;
    let seen: Vec<_> = events
        .iter()
        .map(|e| (e.kind, e.group.as_deref(), e.value.as_deref()))
        .collect();
    assert_eq!(
        seen,
        [
            (RoleChanged, None, Some("editor")),
            (StatusChanged, None, Some("locked")),
            (GroupMemberAdded, Some(b.as_str()), None),
            (GroupMemberRemoved, Some(a.as_str()), None),
        ]
    );
    for event in events {
        assert_eq!(event.actor, session.account.id.to_string());
        assert_eq!(event.target.as_deref(), Some(eva.id.as_str()));
        assert_eq!(event.request, Some(id.to_string()));
    }

    let again = accounts.update(&admin, &request).await.unwrap();
    assert_eq!(again.account, Some(account));
    // Auch am eigenen Konto ist ein unveränderter Wert keine Änderung, Gruppen sind frei.
    let own = UpdateAccountRequest {
        role: Some("admin".into()),
        status: Some("active".into()),
        ..change(&session.account.id.to_string())
    };
    accounts.update(&admin, &own).await.unwrap();
    assert_eq!(w.details().await, []);
    accounts
        .update(&admin, &to_groups(&own.account_id, &[&a]))
        .await
        .unwrap();
    assert_eq!(w.details().await.len(), 1);

    // Ein ungültiges Feld lässt auch die gültigen fallen.
    let before = w.state().await;
    let mixed = UpdateAccountRequest {
        role: Some("viewer".into()),
        ..to_groups(&eva.id, &[&Uuid::now_v7().to_string()])
    };
    assert_error!(accounts.update(&admin, &mixed).await, AuthError::Invalid);
    let mixed = UpdateAccountRequest {
        status: Some("locked".into()),
        ..to_groups(&own.account_id, &[&b])
    };
    assert_error!(
        accounts.update(&admin, &mixed).await,
        AuthError::ChangeNotAllowed
    );
    assert_eq!(w.state().await, before);
    assert_eq!(w.details().await, []);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_locked_account_is_out_and_stays_out() {
    let w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let eva = w.member(&admin, "eva", "viewer", 2).await;
    let mut counter = 1;
    for status in ["locked", "disabled"] {
        counter += 1;
        let current = w.log_in(2, counter).await.unwrap();
        assert!(w.resolves(&current).await);
        accounts
            .update(&admin, &to_status(&eva.id, status))
            .await
            .unwrap();
        assert!(!w.resolves(&current).await);
        counter += 1;
        assert_error!(w.log_in(2, counter).await, AuthError::Rejected);
        accounts
            .update(&admin, &to_status(&eva.id, "active"))
            .await
            .unwrap();
        assert!(!w.resolves(&current).await, "{status}");
        assert!(!w.resolves(&eva.session).await, "{status}");
        assert!(w.resolves(&session).await, "nur das betroffene Konto");
    }
    assert!(w.log_in(2, counter).await.is_ok());

    // Auch ein offener Link endet, und zwar endgültig.
    for status in ["locked", "disabled"] {
        let created = w.create(&admin, status, "viewer").await;
        let (id, url) = (created.account.unwrap().id, created.setup_link.unwrap().url);
        let begun = w.auth.start_setup(token_of(&url)).await.unwrap();
        accounts
            .update(&admin, &to_status(&id, status))
            .await
            .unwrap();
        assert_error!(w.use_link(&url, 3).await, AuthError::LinkInvalid);
        accounts
            .update(&admin, &to_status(&id, "active"))
            .await
            .unwrap();
        assert_error!(w.use_link(&url, 3).await, AuthError::LinkInvalid);
        let finished = w.auth.finish_setup(begun.id, answer(&begun, 3, 1));
        assert_error!(finished.await, AuthError::Rejected);
    }
}

/// Anmeldung und Sperre gleichzeitig: Keine Session überlebt, auch nicht das Aktivieren.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_login_never_outruns_the_lock() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let eva = w.member(&admin, "eva", "viewer", 2).await;
    let left = "SELECT count(*) FROM iam.sessions s JOIN iam.accounts a ON a.id = s.account_id
                WHERE a.user_name = 'eva'";
    let lock = to_status(&eva.id, "locked");
    for counter in 2..12 {
        let (_, locked) = tokio::join!(w.log_in(2, counter), accounts.update(&admin, &lock));
        locked.unwrap();
        assert_eq!(w.count(left).await, 0);
        accounts
            .update(&admin, &to_status(&eva.id, "active"))
            .await
            .unwrap();
        assert_eq!(w.count(left).await, 0);
    }

    // Gezielt: Die Anmeldung hat ihre Session schon eingefügt und hält vor dem Ereignis an.
    // Ohne gemeinsame Sperre des Kontos sähe das Löschen sie noch nicht.
    let auth = w.auth.clone();
    let login = async {
        let ceremony = auth.start_login().await.unwrap();
        let answer = answer(&ceremony, 2, 20);
        auth.finish_login(ceremony.id, answer).await
    };
    let (login, locked) = w.in_order(login, accounts.update(&admin, &lock)).await;
    assert!(login.is_ok(), "die Anmeldung kam zuerst");
    locked.unwrap();
    assert_eq!(w.count(left).await, 0);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn forbidden_changes_change_nothing() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let first = w.principal(&session).await;
    let first_id = session.account.id.to_string();
    let accounts = w.accounts();
    let second = w.member(&first, "zweiter", "admin", 2).await;
    let other = w.principal(&second.session).await;
    let locked = w.create(&first, "zu", "viewer").await.account.unwrap().id;
    accounts
        .update(&first, &to_status(&locked, "locked"))
        .await
        .unwrap();
    w.details().await;
    let before = w.state().await;

    for (actor, request) in [
        (&other, to_role(&second.id, "viewer")),
        (&other, to_status(&second.id, "locked")),
        (&other, to_status(&second.id, "disabled")),
        (&first, to_role(&first_id, "editor")),
        (&first, to_status(&first_id, "disabled")),
        // Den ersten Admin stuft auch kein anderer herab.
        (&other, to_role(&first_id, "editor")),
        (&other, to_role(&first_id, "viewer")),
    ] {
        assert_error!(
            accounts.update(actor, &request).await,
            AuthError::ChangeNotAllowed
        );
    }
    // Mit Passkey oder gesperrt gibt es keinen neuen Link.
    for id in [&second.id, &locked] {
        assert_error!(
            accounts.renew_link(&first, id).await,
            AuthError::ChangeNotAllowed
        );
    }
    assert_eq!(w.state().await, before);
    assert_eq!(w.details().await, []);

    // Sperren darf ihn ein anderer Admin, und zurückholen auch.
    accounts
        .update(&other, &to_status(&first_id, "locked"))
        .await
        .unwrap();
    assert!(!w.resolves(&session).await);
    assert_error!(
        bootstrap::run(&w.app, "admin").await,
        BootstrapError::AlreadySetUp
    );
    accounts
        .update(&other, &to_status(&first_id, "active"))
        .await
        .unwrap();
    assert!(w.log_in(1, 2).await.is_ok());
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_locked_first_admin_gets_no_link() {
    let mut w = world().await;
    w.bootstrap().await;
    w.sql("UPDATE iam.accounts SET status = 'locked'").await;
    let before = w.state().await;
    assert_error!(
        bootstrap::run(&w.app, "admin").await,
        BootstrapError::NotActive
    );
    assert_eq!(w.state().await, before);
}

/// Der Principal beider ist schon aufgelöst; es zählt trotzdem der Stand unter der Sperre.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn of_two_admins_against_each_other_one_wins() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let first = w.principal(&session).await;
    let accounts = w.accounts();
    let (a, b) = (
        w.member(&first, "a", "admin", 2).await,
        w.member(&first, "b", "admin", 3).await,
    );
    let (as_a, as_b) = (w.principal(&a.session).await, w.principal(&b.session).await);
    for counter in 2..12 {
        w.details().await;
        let (on_b, on_a) = (to_status(&b.id, "locked"), to_status(&a.id, "locked"));
        let (x, y) = tokio::join!(accounts.update(&as_a, &on_b), accounts.update(&as_b, &on_a));
        assert_eq!(u8::from(x.is_ok()) + u8::from(y.is_ok()), 1);
        assert_error!(if x.is_ok() { y } else { x }, AuthError::Unauthenticated);
        assert_eq!(w.details().await.len(), 1);
        w.sql("UPDATE iam.accounts SET status = 'active'").await;
        // Die Sperre hat die Sessions des Verlierers gelöscht.
        for key in [2, 3] {
            w.log_in(key, counter).await.unwrap();
        }
        w.details().await;

        // Gegenseitig herabgestuft: Der Verlierer ist noch aktiv, darf es aber nicht mehr.
        let (on_b, on_a) = (to_role(&b.id, "viewer"), to_role(&a.id, "viewer"));
        let (x, y) = tokio::join!(accounts.update(&as_a, &on_b), accounts.update(&as_b, &on_a));
        assert_eq!(u8::from(x.is_ok()) + u8::from(y.is_ok()), 1);
        assert_error!(if x.is_ok() { y } else { x }, AuthError::Denied(_));
        let kinds: Vec<_> = w.details().await.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            [AuditEventKind::RoleChanged, AuditEventKind::ActionDenied]
        );
        w.sql("UPDATE iam.accounts SET role = 'admin'").await;
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_new_link_replaces_the_old_one() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let created = w.create(&admin, "eva", "viewer").await;
    let (id, old) = (created.account.unwrap().id, created.setup_link.unwrap().url);
    let begun = w.auth.start_setup(token_of(&old)).await.unwrap();
    w.details().await;

    let (request, renewed) = requested(accounts.renew_link(&admin, &id)).await;
    let new = renewed.unwrap().url;
    assert_eq!(
        w.details().await,
        [Details {
            kind: AuditEventKind::SetupLinkIssued,
            actor: session.account.id.to_string(),
            target: Some(id.clone()),
            group: None,
            value: None,
            request: Some(request.to_string()),
        }]
    );
    assert_error!(w.use_link(&old, 2).await, AuthError::LinkInvalid);
    let finished = w.auth.finish_setup(begun.id, answer(&begun, 2, 1));
    assert_error!(finished.await, AuthError::Rejected);
    assert!(w.use_link(&new, 2).await.is_ok());

    // Auch nach Ablauf des Links, denn dafür gibt es ihn.
    let late = w.create(&admin, "spaet", "viewer").await;
    w.sql("UPDATE iam.setup_links SET expires_at = now() WHERE used_at IS NULL")
        .await;
    let url = late.setup_link.unwrap().url;
    assert_error!(w.use_link(&url, 3).await, AuthError::LinkInvalid);
    let id = late.account.unwrap().id;
    let url = accounts.renew_link(&admin, &id).await.unwrap().url;
    assert!(w.use_link(&url, 3).await.is_ok());
}

/// Jede ändernde Methode verlangt `user.manage`; je Versuch genau ein Eintrag.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn without_the_permission_nothing_changes() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    for (role, key) in [("viewer", 2), ("editor", 3)] {
        let member = w.member(&admin, role, role, key).await;
        let principal = w.principal(&member.session).await;
        let id = session.account.id.to_string();
        w.details().await;
        let before = w.state().await;
        // Auch Unlesbares ist zuerst eine fehlende Berechtigung.
        let invalid = new_account("", "", &[]);
        let refused = [
            (
                accounts.create(&principal, &invalid).await.map(drop),
                Permission::UserManage,
            ),
            (
                accounts
                    .update(&principal, &to_status(&id, "locked"))
                    .await
                    .map(drop),
                Permission::UserManage,
            ),
            (
                accounts.renew_link(&principal, &id).await.map(drop),
                Permission::UserManage,
            ),
            (
                accounts.reset_factors(&principal, &id).await.map(drop),
                Permission::UserManage,
            ),
            (
                accounts.create_group(&principal, "Familie").await.map(drop),
                Permission::UserManage,
            ),
            (
                accounts.groups(&principal, 50, 0).await.map(drop),
                Permission::UserRead,
            ),
        ];
        let events = w.listed().await.events;
        assert_eq!(events.len(), refused.len());
        for ((result, permission), event) in refused.into_iter().zip(events) {
            assert_error!(result, AuthError::Denied(_));
            assert_eq!(event.kind(), AuditEventKind::ActionDenied);
            assert_eq!(event.permission.as_deref(), Some(permission.as_str()));
            assert_eq!(event.account_id, member.id);
        }
        assert_eq!(w.state().await, before);
    }
}

/// Lässt sich das Ereignis nicht vormerken, gilt auch die Änderung am Konto nicht.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn an_account_change_without_its_event_does_not_happen() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let eva = w.create(&admin, "eva", "viewer").await.account.unwrap().id;
    let before = w.state().await;
    w.sql("REVOKE INSERT (target_account_id) ON iam.audit_outbox FROM iam_app")
        .await;
    for request in [to_role(&eva, "editor"), to_status(&eva, "locked")] {
        assert_error!(
            accounts.update(&admin, &request).await,
            AuthError::Database(_)
        );
    }
    let ben = new_account("ben", "viewer", &[]);
    let create = accounts.create(&admin, &ben);
    assert_error!(create.await, AuthError::Database(_));
    assert_error!(
        accounts.renew_link(&admin, &eva).await,
        AuthError::Database(_)
    );
    assert_error!(
        accounts.create_group(&admin, "Familie").await,
        AuthError::Database(_)
    );
    assert_eq!(w.state().await, before);
}

/// Die Datenbank nimmt nur vollständige Ereignisse und bekannte Werte an.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn incomplete_account_events_are_refused() {
    let mut w = world().await;
    for sql in [
        "INSERT INTO iam.audit_outbox (kind, account_id, new_value)
         VALUES ('role_changed', uuidv7(), 'viewer')",
        "INSERT INTO iam.audit_outbox (kind, account_id, target_account_id)
         VALUES ('role_changed', uuidv7(), uuidv7())",
        "INSERT INTO iam.audit_outbox (kind, account_id, target_account_id, new_value)
         VALUES ('status_changed', uuidv7(), uuidv7(), 'Eva')",
        "INSERT INTO iam.audit_outbox (kind, account_id, new_value)
         VALUES ('signed_in', uuidv7(), 'viewer')",
        "INSERT INTO iam.audit_outbox (kind, account_id, target_account_id)
         VALUES ('group_member_added', uuidv7(), uuidv7())",
        "INSERT INTO iam.audit_outbox (kind, account_id) VALUES ('group_created', uuidv7())",
        "INSERT INTO iam.audit_outbox (kind, account_id) VALUES ('factors_reset', uuidv7())",
        "INSERT INTO iam.audit_outbox (kind, account_id) VALUES ('erfunden', uuidv7())",
    ] {
        let error = w.owner.execute(sql).await.unwrap_err();
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("23514"), "{sql}");
    }
}

// TOTP

/// Weit außerhalb jeder erlaubten Abweichung.
const FAR: i64 = 1_000;

struct App {
    totp: Totp,
}

impl App {
    /// Wie eine Authenticator-App: nur aus dem Text der Antwort.
    fn scan(setup: &TotpSetup) -> Self {
        let secret = Secret::try_from_base32(&setup.secret).unwrap();
        assert_eq!(secret.as_bytes().len(), 20);
        let totp = Builder::new().with_secret(secret).build().unwrap();
        Self { totp }
    }

    /// Code für jetzt oder so viele Zeitschritte später, nach der Uhr der Datenbank.
    async fn code(&self, w: &mut World, steps: i64) -> String {
        let now = w
            .count("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .await;
        let time = u64::try_from(now + steps * 30).unwrap();
        self.totp.generate(time).to_string()
    }
}

impl World {
    async fn begin_totp(&self, session: &SignedIn) -> Result<App, AuthError> {
        let setup = self.auth.start_totp(session.session.expose()).await?;
        Ok(App::scan(&setup))
    }

    async fn confirm(&self, session: &SignedIn, code: &str) -> Result<(), AuthError> {
        self.auth.finish_totp(session.session.expose(), code).await
    }

    /// Bestätigtes TOTP, dessen aktueller Code wieder frei ist.
    async fn with_totp(&mut self, session: &SignedIn) -> App {
        let app = self.begin_totp(session).await.unwrap();
        let code = app.code(self, 0).await;
        self.confirm(session, &code).await.unwrap();
        self.free_codes().await;
        app
    }

    /// Als wäre seit dem letzten benutzten Code Zeit vergangen.
    async fn free_codes(&mut self) {
        self.sql("UPDATE iam.totp SET last_step = last_step - 10")
            .await;
    }

    async fn totp_login(&self, name: &str, code: &str) -> Result<SignedIn, AuthError> {
        self.auth.login_with_totp(name, code).await
    }

    async fn failures(&mut self) -> i64 {
        self.count("SELECT failures::bigint FROM iam.totp").await
    }

    /// Restdauer der Bremse in Sekunden, 0 ohne Bremse.
    async fn pause(&mut self) -> i64 {
        self.count(
            "SELECT coalesce(ceil(extract(epoch FROM locked_until - clock_timestamp())), 0)::bigint
             FROM iam.totp",
        )
        .await
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn totp_counts_only_once_confirmed() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let app = w.begin_totp(&session).await.unwrap();
    let code = app.code(&mut w, 0).await;
    assert!(
        !w.auth
            .resolve_session(session.session.expose())
            .await
            .unwrap()
            .has_totp
    );
    assert_error!(w.totp_login("admin", &code).await, AuthError::Rejected);
    // Ein offener Versuch wird dabei nicht gezählt.
    assert_eq!(w.failures().await, 0);

    let wrong = app.code(&mut w, FAR).await;
    for wrong in [wrong.as_str(), "", "12345", "abcdef"] {
        assert_error!(w.confirm(&session, wrong).await, AuthError::TotpCodeInvalid);
    }
    w.sql("DELETE FROM iam.audit_outbox").await;
    let (request, done) = requested(w.confirm(&session, &code)).await;
    done.unwrap();
    assert_eq!(
        w.events().await,
        [(
            AuditEventKind::TotpRegistered,
            session.account.id,
            Some(request)
        )]
    );
    assert!(
        w.auth
            .resolve_session(session.session.expose())
            .await
            .unwrap()
            .has_totp
    );

    // Der Code der Bestätigung ist verbraucht, der nächste gilt.
    assert_error!(w.totp_login("admin", &code).await, AuthError::Rejected);
    let next = app.code(&mut w, 1).await;
    w.sql("DELETE FROM iam.audit_outbox").await;
    let (request, signed_in) = requested(w.totp_login("admin", &next)).await;
    let signed_in = signed_in.unwrap();
    assert!(signed_in.account.has_totp);
    assert!(w.resolves(&signed_in).await);
    assert_eq!(
        w.events().await,
        [(AuditEventKind::SignedIn, session.account.id, Some(request))]
    );
    // Auch ein älterer, noch gültiger Code zählt danach nicht mehr.
    for used in [&code, &next] {
        assert_error!(w.totp_login("admin", used).await, AuthError::Rejected);
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_new_attempt_replaces_the_open_one() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let first = w.begin_totp(&session).await.unwrap();
    let second = w.begin_totp(&session).await.unwrap();
    assert_eq!(w.count("SELECT count(*) FROM iam.totp").await, 1);
    let code = first.code(&mut w, 0).await;
    assert_error!(w.confirm(&session, &code).await, AuthError::TotpCodeInvalid);
    let code = second.code(&mut w, 0).await;
    w.confirm(&session, &code).await.unwrap();

    // Ein aktives TOTP ersetzt niemand, auch nicht mit einem gültigen Code.
    let before: String = sqlx::query_scalar("SELECT t::text FROM iam.totp t")
        .fetch_one(&mut w.owner)
        .await
        .unwrap();
    let next = second.code(&mut w, 1).await;
    assert_error!(w.begin_totp(&session).await, AuthError::ChangeNotAllowed);
    assert_error!(
        w.confirm(&session, &next).await,
        AuthError::ChangeNotAllowed
    );
    let after: String = sqlx::query_scalar("SELECT t::text FROM iam.totp t")
        .fetch_one(&mut w.owner)
        .await
        .unwrap();
    assert_eq!(before, after);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn open_attempts_end_after_fifteen_minutes() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    assert_error!(
        w.confirm(&session, "123456").await,
        AuthError::ChangeNotAllowed
    );
    let app = w.begin_totp(&session).await.unwrap();
    w.sql("UPDATE iam.totp SET created_at = now() - interval '14 minutes'")
        .await;
    w.auth.purge().await.unwrap();
    assert_eq!(w.count("SELECT count(*) FROM iam.totp").await, 1);
    w.sql("UPDATE iam.totp SET created_at = now() - interval '15 minutes'")
        .await;
    let code = app.code(&mut w, 0).await;
    assert_error!(
        w.confirm(&session, &code).await,
        AuthError::ChangeNotAllowed
    );
    w.auth.purge().await.unwrap();
    assert_eq!(w.count("SELECT count(*) FROM iam.totp").await, 0);

    // Ein bestätigtes bleibt.
    w.with_totp(&session).await;
    w.sql("UPDATE iam.totp SET created_at = now() - interval '1 year'")
        .await;
    w.auth.purge().await.unwrap();
    assert_eq!(w.count("SELECT count(*) FROM iam.totp").await, 1);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn setting_up_totp_needs_a_recent_login() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("UPDATE iam.sessions SET created_at = now() - interval '9 minutes'")
        .await;
    let app = w.begin_totp(&session).await.unwrap();
    let code = app.code(&mut w, 0).await;
    let state = "SELECT t::text FROM iam.totp t";
    let before: String = sqlx::query_scalar(state)
        .fetch_one(&mut w.owner)
        .await
        .unwrap();
    w.sql("UPDATE iam.sessions SET created_at = now() - interval '601 seconds'")
        .await;
    assert_error!(w.begin_totp(&session).await, AuthError::LoginTooOld);
    assert_error!(w.confirm(&session, &code).await, AuthError::LoginTooOld);
    let after: String = sqlx::query_scalar(state)
        .fetch_one(&mut w.owner)
        .await
        .unwrap();
    assert_eq!(before, after);
    // Die Session selbst gilt weiter, und eine neue Anmeldung genügt.
    assert!(w.resolves(&session).await);
    let fresh = w.log_in(1, 2).await.unwrap();
    w.confirm(&fresh, &code).await.unwrap();

    for unknown in ["", "x", &B64.encode([7; 32])] {
        assert_error!(w.auth.start_totp(unknown).await, AuthError::Unauthenticated);
        assert_error!(
            w.auth.finish_totp(unknown, &code).await,
            AuthError::Unauthenticated
        );
    }
    w.sql("UPDATE iam.accounts SET status = 'locked'").await;
    assert_error!(w.begin_totp(&fresh).await, AuthError::Unauthenticated);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn totp_needs_a_passkey() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    w.sql("DELETE FROM iam.passkeys").await;
    assert_error!(w.begin_totp(&session).await, AuthError::ChangeNotAllowed);
    assert_eq!(w.count("SELECT count(*) FROM iam.totp").await, 0);
}

/// Nach außen gleich: Name, Code, TOTP oder Status falsch.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn rejected_totp_logins_look_the_same() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    w.member(&admin, "eva", "viewer", 2).await;
    let app = w.with_totp(&session).await;
    let code = app.code(&mut w, 0).await;
    let wrong = app.code(&mut w, FAR).await;
    let sessions = "SELECT count(*) FROM iam.sessions";
    let before = w.count(sessions).await;
    let api = AuthApi(w.auth.clone());
    let mut answers = Vec::new();
    let long = "a".repeat(100_000);
    for (name, code) in [
        ("admin", wrong.as_str()),
        ("admin", ""),
        ("admin", long.as_str()),
        ("eva", &code),
        ("niemand", &code),
        ("", &code),
        ("Admin", &code),
        ("admin\0", &code),
        (&long, &code),
    ] {
        let request = Request::new(LoginWithTotpRequest {
            user_name: name.into(),
            code: code.into(),
        });
        let status = api.login_with_totp(request).await.unwrap_err();
        answers.push((
            status.code(),
            status.message().to_owned(),
            status.details().to_vec(),
        ));
    }
    for status in ["disabled", "locked"] {
        sqlx::query("UPDATE iam.accounts SET status = $1")
            .bind(status)
            .execute(&mut w.owner)
            .await
            .unwrap();
        let request = Request::new(LoginWithTotpRequest {
            user_name: "admin".into(),
            code: code.clone(),
        });
        let status = api.login_with_totp(request).await.unwrap_err();
        answers.push((
            status.code(),
            status.message().to_owned(),
            status.details().to_vec(),
        ));
    }
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    assert_eq!(w.count(sessions).await, before);
    // Gezählt haben nur die drei für das aktive Konto mit TOTP.
    assert_eq!(w.failures().await, 3);
    w.sql("UPDATE iam.accounts SET status = 'active'").await;
    assert!(w.totp_login("admin", &code).await.is_ok());
    assert_eq!(w.failures().await, 0);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn failures_slow_down_only_totp() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let app = w.with_totp(&session).await;
    let wrong = app.code(&mut w, FAR).await;
    for failures in 1..=4 {
        assert_error!(w.totp_login("admin", &wrong).await, AuthError::Rejected);
        assert_eq!((w.failures().await, w.pause().await), (failures, 0));
    }
    for (failures, seconds) in [
        (5, 60),
        (6, 120),
        (7, 240),
        (8, 480),
        (9, 960),
        (10, 1920),
        (11, 3600),
        (12, 3600),
    ] {
        assert_error!(w.totp_login("admin", &wrong).await, AuthError::Rejected);
        assert_eq!(w.failures().await, failures);
        let pause = w.pause().await;
        assert!(
            (seconds - 30..=seconds).contains(&pause),
            "{failures}: {pause}"
        );
        // Gebremst zählt nichts, weder der richtige noch der falsche Code.
        let right = app.code(&mut w, 0).await;
        for code in [&right, &wrong] {
            assert_error!(w.totp_login("admin", code).await, AuthError::Rejected);
        }
        assert_eq!(w.failures().await, failures);
        assert!(w.pause().await <= pause, "die Bremse verlängert sich nicht");
        w.sql("UPDATE iam.totp SET locked_until = now()").await;
    }

    // Der Passkey bleibt frei und löst die Bremse nicht.
    assert_error!(w.totp_login("admin", &wrong).await, AuthError::Rejected);
    assert!(w.log_in(1, 2).await.is_ok());
    assert_eq!(w.failures().await, 13);
    let right = app.code(&mut w, 0).await;
    assert_error!(w.totp_login("admin", &right).await, AuthError::Rejected);

    // Erst eine Anmeldung mit TOTP setzt zurück.
    w.sql("UPDATE iam.totp SET locked_until = now()").await;
    let right = app.code(&mut w, 0).await;
    w.totp_login("admin", &right).await.unwrap();
    assert_eq!((w.failures().await, w.pause().await), (0, 0));
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_code_counts_once_even_in_parallel() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let app = w.with_totp(&session).await;
    let code = app.code(&mut w, 0).await;
    let before = w.count("SELECT count(*) FROM iam.sessions").await;
    let login = || w.totp_login("admin", &code);
    let (a, b, c, d) = tokio::join!(login(), login(), login(), login());
    let results = [a, b, c, d];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for result in results {
        assert!(matches!(result, Ok(_) | Err(AuthError::Rejected)));
    }
    assert_eq!(
        w.count("SELECT count(*) FROM iam.sessions").await,
        before + 1
    );
}

/// Parallel geraten: Kein Versuch entgeht der Zählung.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn parallel_failures_are_all_counted() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let app = w.with_totp(&session).await;
    let wrong = app.code(&mut w, FAR).await;
    let login = || w.totp_login("admin", &wrong);
    let _ = tokio::join!(login(), login(), login(), login());
    assert_eq!(w.failures().await, 4);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn unreadable_secrets_are_an_internal_error() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let eva = w.member(&admin, "eva", "viewer", 2).await;
    let app = w.with_totp(&session).await;
    let code = app.code(&mut w, 0).await;
    let request = || {
        Request::new(LoginWithTotpRequest {
            user_name: "admin".into(),
            code: code.clone(),
        })
    };
    let dir = tempfile::tempdir().unwrap();
    let other_key = Auth::new(
        w.app.clone(),
        channel(dir.path().join("keiner.sock"), "iam"),
        new_key(&dir.path().join("key")),
    );
    let status = AuthApi(other_key)
        .login_with_totp(request())
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Internal);

    // Geheimnis des Admins in die Zeile von eva kopiert: Sie kann damit nichts anfangen.
    w.with_totp(&eva.session).await;
    w.sql(
        "UPDATE iam.totp t SET secret = o.secret FROM iam.totp o JOIN iam.accounts a
         ON a.id = o.account_id WHERE a.user_name = 'admin' AND t.account_id <> o.account_id",
    )
    .await;
    assert_error!(w.totp_login("eva", &code).await, AuthError::Secret(_));
    assert_eq!(
        w.count("SELECT sum(failures)::bigint FROM iam.totp").await,
        0
    );
    assert!(w.totp_login("admin", &code).await.is_ok());
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn no_totp_secret_is_stored_in_plain_text() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let setup = w.auth.start_totp(session.session.expose()).await.unwrap();
    let app = App::scan(&setup);
    for confirmed in [false, true] {
        if confirmed {
            let code = app.code(&mut w, 0).await;
            w.confirm(&session, &code).await.unwrap();
        }
        let dump: String = sqlx::query_scalar(
            "SELECT string_agg(row::text, ' ') FROM (
                 SELECT t::text AS row FROM iam.totp t
                 UNION ALL SELECT o::text FROM iam.audit_outbox o
                 UNION ALL SELECT s::text FROM iam.sessions s
                 UNION ALL SELECT c::text FROM iam.ceremonies c) rows",
        )
        .fetch_one(&mut w.owner)
        .await
        .unwrap();
        assert!(dump.contains("k1"), "Gegenprobe");
        let raw = app.totp.secret().as_bytes();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let base64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw);
        let dump = dump.to_lowercase();
        for notation in [setup.secret.as_str(), &hex, &base64, &B64.encode(raw)] {
            assert!(!dump.contains(&notation.to_lowercase()));
        }
        // Auch nicht als Bytes eines Textes in einer Bytefolge.
        let text_hex: String = setup.secret.bytes().map(|b| format!("{b:02x}")).collect();
        assert!(!dump.contains(&text_hex));
    }
}

/// Wartet, bis so viele Verbindungen von iam wirklich an einer Sperre hängen.
async fn wait_until_blocked(pool: &PgPool, count: i64) {
    let waiting = "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid)
         WHERE NOT l.granted AND a.usename = 'iam_app' AND a.datname = current_database()";
    for _ in 0..400 {
        let found: i64 = sqlx::query_scalar(waiting).fetch_one(pool).await.unwrap();
        if found >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("es warten keine {count} Verbindungen");
}

/// Das Aufräumen löscht den Versuch, während er bestätigt wird.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_deleted_attempt_is_never_confirmed() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let app = w.begin_totp(&session).await.unwrap();
    let code = app.code(&mut w, 0).await;
    w.sql("DELETE FROM iam.audit_outbox").await;
    w.sql("BEGIN").await;
    w.sql("DELETE FROM iam.totp").await;
    let (pool, auth) = (w.app.clone(), w.auth.clone());
    let release = async {
        wait_until_blocked(&pool, 1).await;
        w.owner.execute("COMMIT").await.unwrap();
    };
    let (confirmed, ()) = tokio::join!(auth.finish_totp(session.session.expose(), &code), release);
    assert_error!(confirmed, AuthError::ChangeNotAllowed);
    assert!(w.events().await.is_empty());
}

/// Sonst verriete die Wartezeit gleichzeitiger Versuche, ob es das Konto gibt.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn attempts_for_an_unknown_name_queue_like_for_an_account() {
    let w = world().await;
    w.set_up().await;
    for name in ["admin", "niemand"] {
        // Hält die Sperre, die ein erster Versuch mit diesem Namen nähme.
        let mut first = w.app.begin().await.unwrap();
        let account: Uuid = sqlx::query_scalar(
            "SELECT coalesce((SELECT id FROM iam.accounts WHERE user_name = $1), md5($1)::uuid)",
        )
        .bind(name)
        .fetch_one(&mut *first)
        .await
        .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(account)
            .execute(&mut *first)
            .await
            .unwrap();
        let (pool, auth) = (w.app.clone(), w.auth.clone());
        let mut second = tokio::spawn(async move { auth.login_with_totp(name, "123456").await });
        wait_until_blocked(&pool, 1).await;
        // Ein anderer unbekannter Name wartet nicht mit.
        assert_error!(w.totp_login("andere", "123456").await, AuthError::Rejected);
        let waited = tokio::time::timeout(Duration::from_millis(200), &mut second).await;
        assert!(waited.is_err(), "{name} wartet nicht");
        first.rollback().await.unwrap();
        assert_error!(second.await.unwrap(), AuthError::Rejected);
    }
}

// Faktoren zurücksetzen

impl World {
    /// Beide Vorgänge gleichzeitig: `first` hat seine Änderung schon gemacht und hält vor
    /// dem Ereignis an, bis auch `second` wartet.
    async fn in_order<A: Future, B: Future>(
        &mut self,
        first: A,
        second: B,
    ) -> (A::Output, B::Output) {
        self.sql("BEGIN").await;
        self.sql("LOCK TABLE iam.audit_outbox").await;
        let pool = self.app.clone();
        let second = async {
            wait_until_blocked(&pool, 1).await;
            second.await
        };
        let release = async {
            wait_until_blocked(&pool, 2).await;
            self.owner.execute("COMMIT").await.unwrap();
        };
        let (first, second, ()) = tokio::join!(first, second, release);
        (first, second)
    }

    /// Sessions, Passkeys und TOTP von `eva`.
    async fn left_of_eva(&mut self) -> [i64; 3] {
        [
            self.count(
                "SELECT count(*) FROM iam.sessions s JOIN iam.accounts a ON a.id = s.account_id
                 WHERE a.user_name = 'eva'",
            )
            .await,
            self.count(
                "SELECT count(*) FROM iam.passkeys p JOIN iam.accounts a ON a.id = p.account_id
                 WHERE a.user_name = 'eva'",
            )
            .await,
            self.count(
                "SELECT count(*) FROM iam.totp t JOIN iam.accounts a ON a.id = t.account_id
                 WHERE a.user_name = 'eva'",
            )
            .await,
        ]
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_reset_ends_every_factor_and_session_and_issues_a_link() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let group = accounts.create_group(&admin, "Familie").await.unwrap().id;
    let eva = w.member(&admin, "eva", "editor", 2).await;
    accounts
        .update(&admin, &to_groups(&eva.id, &[&group]))
        .await
        .unwrap();
    let mut old = eva.session;
    let mut key = 2;
    // Mit aktivem TOTP, mit einem offenen Versuch und ganz ohne.
    for totp in [Some(true), Some(false), None] {
        let app = match totp {
            Some(true) => Some(w.with_totp(&old).await),
            Some(false) => Some(w.begin_totp(&old).await.unwrap()),
            None => None,
        };
        let second = w.log_in(key, 2).await.unwrap();
        w.details().await;

        let (request, reset) = requested(accounts.reset_factors(&admin, &eva.id)).await;
        let reset = reset.unwrap();
        let account = reset.account.unwrap();
        assert_eq!(
            [&account.id, &account.role, &account.status],
            [&eva.id, "editor", "active"]
        );
        assert_eq!(
            (&account.group_ids, account.has_passkey),
            (&vec![group.clone()], false)
        );
        let event = |kind| Details {
            kind,
            actor: session.account.id.to_string(),
            target: Some(eva.id.clone()),
            group: None,
            value: None,
            request: Some(request.to_string()),
        };
        assert_eq!(
            w.details().await,
            [
                event(AuditEventKind::FactorsReset),
                event(AuditEventKind::SetupLinkIssued)
            ]
        );
        assert_eq!(w.left_of_eva().await, [0; 3], "{totp:?}");
        for ended in [&old, &second] {
            let resolved = w.auth.resolve_session(ended.session.expose()).await;
            assert_error!(resolved, AuthError::Unauthenticated);
        }
        assert!(w.resolves(&session).await, "nur das betroffene Konto");
        assert_error!(w.log_in(key, 3).await, AuthError::Rejected);
        if let Some(app) = app {
            let code = app.code(&mut w, 0).await;
            assert_error!(w.totp_login("eva", &code).await, AuthError::Rejected);
            assert_error!(w.confirm(&old, &code).await, AuthError::Unauthenticated);
        }

        // Ein zweiter Klick ändert nichts, der erste Link gilt weiter.
        let before = w.state().await;
        assert_error!(
            accounts.reset_factors(&admin, &eva.id).await,
            AuthError::ChangeNotAllowed
        );
        assert_eq!(w.state().await, before);
        assert_eq!(w.details().await, []);
        key += 1;
        old = w
            .use_link(&reset.setup_link.unwrap().url, key)
            .await
            .unwrap();
        assert!(!old.account.has_totp);
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn resetting_an_inactive_account_issues_no_link() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    for (status, key) in [("locked", 2), ("disabled", 3)] {
        let member = w.member(&admin, status, "viewer", key).await;
        let app = w.with_totp(&member.session).await;
        accounts
            .update(&admin, &to_status(&member.id, status))
            .await
            .unwrap();
        w.details().await;
        let reset = accounts.reset_factors(&admin, &member.id).await.unwrap();
        assert_eq!(reset.setup_link, None);
        let account = reset.account.unwrap();
        assert_eq!(
            (account.status.as_str(), account.has_passkey),
            (status, false)
        );
        let kinds: Vec<_> = w.details().await.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [AuditEventKind::FactorsReset]);
        let open =
            "SELECT count(*) FROM iam.setup_links WHERE used_at IS NULL AND revoked_at IS NULL";
        assert_eq!(w.count(open).await, 0);

        accounts
            .update(&admin, &to_status(&member.id, "active"))
            .await
            .unwrap();
        assert_error!(w.log_in(key, 2).await, AuthError::Rejected);
        let code = app.code(&mut w, 0).await;
        assert_error!(w.totp_login(status, &code).await, AuthError::Rejected);
        let link = accounts.renew_link(&admin, &member.id).await.unwrap();
        assert!(w.use_link(&link.url, key + 10).await.is_ok());
    }
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_refused_reset_changes_nothing() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let new = w.create(&admin, "neu", "viewer").await;
    let other = w.member(&admin, "zweite", "admin", 2).await;
    w.details().await;
    let before = w.state().await;
    let own = session.account.id.to_string();
    for id in [&own, &new.account.unwrap().id] {
        assert_error!(
            accounts.reset_factors(&admin, id).await,
            AuthError::ChangeNotAllowed
        );
    }
    for id in [Uuid::now_v7().to_string(), "x".into(), String::new()] {
        assert_error!(
            accounts.reset_factors(&admin, &id).await,
            AuthError::AccountNotFound
        );
    }
    assert_eq!(w.state().await, before);
    assert_eq!(w.details().await, []);
    // Ein anderer Admin darf es, auch beim ersten.
    let other = w.principal(&other.session).await;
    assert!(accounts.reset_factors(&other, &own).await.is_ok());
    assert_error!(
        accounts.reset_factors(&admin, &own).await,
        AuthError::Unauthenticated
    );
}

/// Der Principal beider ist schon aufgelöst. Wer zurückgesetzt wurde, darf damit nichts mehr,
/// auch nicht den Gewinner zurücksetzen und dessen Link bekommen.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn of_two_admins_resetting_each_other_one_wins() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let first = w.principal(&session).await;
    let accounts = w.accounts();
    let mut a = w.member(&first, "a", "admin", 2).await;
    let mut b = w.member(&first, "b", "admin", 3).await;
    let (as_a, as_b) = (w.principal(&a.session).await, w.principal(&b.session).await);
    for round in 0..10 {
        w.details().await;
        let on_b = accounts.reset_factors(&as_a, &b.id);
        let on_a = accounts.reset_factors(&as_b, &a.id);
        // Zuletzt in jeder der beiden erzwungenen Reihenfolgen.
        let (x, y) = match round {
            8 => w.in_order(on_b, on_a).await,
            9 => {
                let (y, x) = w.in_order(on_a, on_b).await;
                (x, y)
            }
            _ => tokio::join!(on_b, on_a),
        };
        assert_eq!(u8::from(x.is_ok()) + u8::from(y.is_ok()), 1);
        let a_won = x.is_ok();
        if round >= 8 {
            assert_eq!(a_won, round == 8, "wer zuerst kommt, gewinnt");
        }
        let (reset, refused) = if a_won { (x, y) } else { (y, x) };
        assert_error!(refused, AuthError::Unauthenticated);
        let (winner, loser, as_loser) = if a_won {
            (&a, &mut b, &as_b)
        } else {
            (&b, &mut a, &as_a)
        };
        let events: Vec<_> = w.details().await;
        let seen: Vec<_> = events
            .iter()
            .map(|e| (e.kind, e.actor.as_str(), e.target.as_deref()))
            .collect();
        let (by, on) = (winner.id.as_str(), Some(loser.id.as_str()));
        assert_eq!(
            seen,
            [
                (AuditEventKind::FactorsReset, by, on),
                (AuditEventKind::SetupLinkIssued, by, on),
            ]
        );
        assert!(w.resolves(&winner.session).await);
        let passkeys: i64 =
            sqlx::query_scalar("SELECT count(*) FROM iam.passkeys WHERE account_id = $1::uuid")
                .bind(&winner.id)
                .fetch_one(&mut w.owner)
                .await
                .unwrap();
        assert_eq!(passkeys, 1);

        let before = w.state().await;
        let neu = new_account("neu", "admin", &[]);
        let create = accounts.create(as_loser, &neu);
        assert_error!(create.await, AuthError::Unauthenticated);
        assert_eq!(w.state().await, before);
        assert_eq!(w.details().await, []);
        let url = reset.unwrap().setup_link.unwrap().url;
        loser.session = w.use_link(&url, 10 + round).await.unwrap();
    }

    // Auch eine andere Änderung, die schon auf die Sperre wartet, kommt zu spät.
    let neu = new_account("neu", "admin", &[]);
    let (reset, refused) = w
        .in_order(
            accounts.reset_factors(&as_a, &b.id),
            accounts.create(&as_b, &neu),
        )
        .await;
    reset.unwrap();
    assert_error!(refused, AuthError::Unauthenticated);
    let created = "SELECT count(*) FROM iam.accounts WHERE user_name = 'neu'";
    assert_eq!(w.count(created).await, 0);
}

/// Anmeldung, Einrichtung und Bestätigung gleichzeitig mit dem Zurücksetzen: Nichts davon
/// bleibt übrig, egal wer zuerst kommt.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn nothing_outruns_a_reset() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let created = w.create(&admin, "eva", "viewer").await;
    let eva = created.account.unwrap().id;
    let mut url = created.setup_link.unwrap().url;
    let auth = w.auth.clone();
    let log_in = async |key| {
        let ceremony = auth.start_login().await.unwrap();
        auth.finish_login(ceremony.id, answer(&ceremony, key, 9))
            .await
    };
    let next =
        |reset: Result<ResetFactorsResponse, AuthError>| reset.unwrap().setup_link.unwrap().url;

    // Die Einrichtung kommt zuerst.
    let ceremony = auth.start_setup(token_of(&url)).await.unwrap();
    let set_up = auth.finish_setup(ceremony.id, answer(&ceremony, 2, 1));
    let (done, reset) = w
        .in_order(set_up, accounts.reset_factors(&admin, &eva))
        .await;
    done.unwrap();
    url = next(reset);
    assert_eq!(w.left_of_eva().await, [0; 3]);

    // Die Anmeldung mit Passkey, einmal zuerst und einmal danach.
    w.use_link(&url, 3).await.unwrap();
    let (done, reset) = w
        .in_order(log_in(3), accounts.reset_factors(&admin, &eva))
        .await;
    done.unwrap();
    url = next(reset);
    assert_eq!(w.left_of_eva().await, [0; 3]);
    w.use_link(&url, 4).await.unwrap();
    let (reset, refused) = w
        .in_order(accounts.reset_factors(&admin, &eva), log_in(4))
        .await;
    assert_error!(refused, AuthError::Rejected);
    url = next(reset);
    assert_eq!(w.left_of_eva().await, [0; 3]);

    // Die Bestätigung von TOTP.
    let member = w.use_link(&url, 5).await.unwrap();
    let app = w.begin_totp(&member).await.unwrap();
    let code = app.code(&mut w, 0).await;
    let confirm = auth.finish_totp(member.session.expose(), &code);
    let (done, reset) = w
        .in_order(confirm, accounts.reset_factors(&admin, &eva))
        .await;
    done.unwrap();
    url = next(reset);
    assert_eq!(w.left_of_eva().await, [0; 3]);
    let member = w.use_link(&url, 6).await.unwrap();
    let app = w.begin_totp(&member).await.unwrap();
    let code = app.code(&mut w, 0).await;
    let confirm = auth.finish_totp(member.session.expose(), &code);
    let (reset, refused) = w
        .in_order(accounts.reset_factors(&admin, &eva), confirm)
        .await;
    assert_error!(refused, AuthError::Unauthenticated);
    url = next(reset);
    assert_eq!(w.left_of_eva().await, [0; 3]);

    // Die Anmeldung mit TOTP.
    let member = w.use_link(&url, 7).await.unwrap();
    let app = w.with_totp(&member).await;
    let code = app.code(&mut w, 0).await;
    let login = auth.login_with_totp("eva", &code);
    let (done, reset) = w
        .in_order(login, accounts.reset_factors(&admin, &eva))
        .await;
    done.unwrap();
    url = next(reset);
    assert_eq!(w.left_of_eva().await, [0; 3]);
    let member = w.use_link(&url, 8).await.unwrap();
    let app = w.with_totp(&member).await;
    let code = app.code(&mut w, 0).await;
    let login = auth.login_with_totp("eva", &code);
    let (reset, refused) = w
        .in_order(accounts.reset_factors(&admin, &eva), login)
        .await;
    assert_error!(refused, AuthError::Rejected);
    reset.unwrap();
    assert_eq!(w.left_of_eva().await, [0; 3]);
}

/// Scheitert eines der beiden Ereignisse, bleiben Faktoren, Sessions und Links, wie sie waren.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_reset_without_its_events_does_not_happen() {
    let mut w = world().await;
    let (_, session) = w.set_up().await;
    let admin = w.principal(&session).await;
    let accounts = w.accounts();
    let eva = w.member(&admin, "eva", "viewer", 2).await;
    w.with_totp(&eva.session).await;
    w.details().await;
    let before = w.state().await;
    for refuse in [
        "ALTER TABLE iam.audit_outbox ADD CONSTRAINT probe CHECK (kind <> 'factors_reset')",
        "ALTER TABLE iam.audit_outbox DROP CONSTRAINT probe,
             ADD CONSTRAINT probe CHECK (kind <> 'setup_link_issued')",
    ] {
        w.sql(refuse).await;
        assert_error!(
            accounts.reset_factors(&admin, &eva.id).await,
            AuthError::Database(_)
        );
        assert_eq!(w.state().await, before);
        assert_eq!(w.details().await, []);
    }
    assert_eq!(w.left_of_eva().await, [1; 3]);
}
