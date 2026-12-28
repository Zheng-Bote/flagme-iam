//! iam spricht nie unverschlüsselt und nur mit dem richtigen Server.
//!
//! Der Gegenpart ist ein Ersatz, der nur den TLS-Beginn von PostgreSQL kann.
//! Zertifikate entstehen je Lauf mit `openssl`, damit kein Schlüssel im Repo liegt.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use flagme_iam::probe::{self, ProbeError, check, pool};
use native_tls::{Identity, TlsAcceptor};
use service_core::db::{DbSettings, connect_options};
use service_core::health::health_reporter;

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

struct Certs {
    dir: tempfile::TempDir,
}

impl Certs {
    fn new(san: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let output = Command::new("openssl")
                .args(args)
                .current_dir(dir.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        std::fs::write(
            dir.path().join("server.ext"),
            format!(
                "subjectAltName={san}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n"
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("ca.cnf"),
            "[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n[dn]\nCN=FlagMe Test CA\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        )
        .unwrap();
        run(&[
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", "ca.cnf",
            "-keyout", "ca.key", "-out", "ca.crt",
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=server",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "1",
            "-days",
            "2",
            "-extfile",
            "server.ext",
            "-out",
            "server.crt",
        ]);
        run(&[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "server.key",
            "-out",
            "server.p8",
        ]);
        Self { dir }
    }

    fn ca(&self) -> PathBuf {
        self.dir.path().join("ca.crt")
    }

    fn acceptor(&self) -> TlsAcceptor {
        let read = |name: &str| std::fs::read(self.dir.path().join(name)).unwrap();
        let identity = Identity::from_pkcs8(&read("server.crt"), &read("server.p8")).unwrap();
        TlsAcceptor::new(identity).unwrap()
    }
}

/// Nimmt eine Verbindung an und liefert alles, was der Client im Klartext bzw.
/// nach gelungenem TLS-Aufbau sendet.
fn server(tls: Option<TlsAcceptor>) -> (u16, JoinHandle<(Vec<u8>, bool)>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut seen = vec![0; SSL_REQUEST.len()];
        stream.read_exact(&mut seen).unwrap();
        let Some(acceptor) = tls else {
            stream.write_all(b"N").unwrap();
            let _ = stream.read_to_end(&mut seen);
            return (seen, false);
        };
        stream.write_all(b"S").unwrap();
        let Ok(mut stream) = acceptor.accept(stream) else {
            return (seen, false);
        };
        let mut byte = [0];
        let secured = matches!(stream.read(&mut byte), Ok(1));
        (seen, secured)
    });
    (port, task)
}

async fn probe(port: u16, ca: Option<&Path>) -> ProbeError {
    probe_host("localhost", port, ca).await
}

async fn probe_host(host: &str, port: u16, ca: Option<&Path>) -> ProbeError {
    let settings = DbSettings {
        host: host.into(),
        port,
        database: "flagme".into(),
        user: "iam_app".into(),
        ca_file: ca.map(Path::to_owned),
    };
    check(&pool(connect_options(&settings, "geheim", "test")))
        .await
        .unwrap_err()
}

#[tokio::test]
async fn server_without_tls_gets_no_plaintext() {
    let (port, task) = server(None);
    assert_eq!(probe(port, None).await, ProbeError::Tls);
    let (seen, _) = task.join().unwrap();
    assert_eq!(seen, SSL_REQUEST, "nur die TLS-Anfrage, keine Anmeldedaten");
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let certs = Certs::new("DNS:localhost");
    let (port, task) = server(Some(certs.acceptor()));
    assert_eq!(probe(port, None).await, ProbeError::Tls);
    assert!(!task.join().unwrap().1);
}

#[tokio::test]
async fn certificate_for_another_host_is_rejected() {
    let certs = Certs::new("DNS:other.test");
    let (port, task) = server(Some(certs.acceptor()));
    assert_eq!(probe(port, Some(&certs.ca())).await, ProbeError::Tls);
    assert!(!task.join().unwrap().1);
}

#[tokio::test]
async fn matching_certificate_is_accepted() {
    let certs = Certs::new("DNS:localhost");
    let (port, task) = server(Some(certs.acceptor()));
    // Der Ersatz kann nur TLS; danach bricht die Verbindung ab.
    assert_ne!(probe(port, Some(&certs.ca())).await, ProbeError::Tls);
    assert!(
        task.join().unwrap().1,
        "Anmeldung läuft durch den TLS-Kanal"
    );
}

#[tokio::test]
async fn unreachable_server_ends_in_time() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let started = std::time::Instant::now();
    assert!(matches!(
        probe(port, None).await,
        ProbeError::Timeout | ProbeError::Network(_)
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
}

#[tokio::test]
async fn probe_keeps_running_and_reconnects() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = stream.unwrap().write_all(b"N");
        }
    });
    let settings = DbSettings {
        host: "localhost".into(),
        port,
        database: "flagme".into(),
        user: "iam_app".into(),
        ca_file: None,
    };
    let (reporter, _service) = health_reporter();
    let task = tokio::spawn(probe::run(
        pool(connect_options(&settings, "geheim", "test")),
        reporter,
    ));
    for _ in 0..80 {
        if attempts.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        attempts.load(Ordering::SeqCst) >= 2,
        "neuer Versuch nach Fehler"
    );
    assert!(!task.is_finished());
    task.abort();
}

#[test]
fn log_messages_name_no_credentials() {
    let errors = [
        ProbeError::Timeout,
        ProbeError::Tls,
        ProbeError::from_sqlstate(Some("28P01")),
    ];
    for error in errors {
        let text = error.to_string();
        assert!(
            !text.contains("geheim") && !text.contains("iam_app"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn ip_address_must_be_in_the_certificate() {
    for (san, accepted) in [("IP:127.0.0.1", true), ("IP:127.0.0.2", false)] {
        let certs = Certs::new(san);
        let (port, task) = server(Some(certs.acceptor()));
        let error = probe_host("127.0.0.1", port, Some(&certs.ca())).await;
        assert_eq!(error != ProbeError::Tls, accepted, "{san}: {error}");
        assert_eq!(task.join().unwrap().1, accepted, "{san}");
    }
}
