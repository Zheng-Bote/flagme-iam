//! Mit falschem Schlüssel oder veränderter Datei startet iam nicht.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use service_core::secrets::{Key, Secrets};

fn start(dir: &Path) -> (bool, String) {
    let settings = serde_json::json!({
        "socket": dir.join("iam.sock"),
        "webauthn_socket": dir.join("webauthn.sock"),
        "public_url": "http://localhost:4200",
        "totp_key_file": dir.join("totp-key"),
        "access": {
            "db": { "host": "localhost", "database": "flagme", "user": "iam_app" },
            "secrets_file": dir.join("secrets"),
            "key_file": dir.join("key"),
        }
    });
    let file = dir.join("iam.json");
    std::fs::write(&file, settings.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_flagme-iam"))
        .arg(file)
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn assert_refused(dir: &Path) {
    let (success, text) = start(dir);
    assert!(!success);
    assert!(text.contains("db_password"), "{text}");
    assert!(!text.contains("geheim"), "{text}");
    assert!(!dir.join("iam.sock").exists());
}

fn prepare(service: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    Key::create(&key, "k1").unwrap();
    let mut secrets = Secrets::new(Key::read(&key).unwrap(), service).unwrap();
    secrets.seal("db_password", "geheim").unwrap();
    secrets.save(&dir.path().join("secrets")).unwrap();
    Key::create(&dir.path().join("totp-key"), "k1").unwrap();
    dir
}

#[test]
fn wrong_key_stops_the_start() {
    let dir = prepare("iam");
    let key = dir.path().join("key");
    std::fs::remove_file(&key).unwrap();
    Key::create(&key, "k1").unwrap();
    assert_refused(dir.path());
}

#[test]
fn foreign_or_changed_entry_stops_the_start() {
    // Datei eines anderen Service, nur im Kopf auf iam umgeschrieben: AAD passt nicht.
    let dir = prepare("catalog");
    let file = dir.path().join("secrets");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace("catalog", "iam")).unwrap();
    assert_refused(dir.path());
}

/// Sonst fiele es erst bei der ersten Anmeldung mit TOTP auf.
#[test]
fn without_a_private_totp_key_there_is_no_start() {
    let dir = prepare("iam");
    let key = dir.path().join("totp-key");
    let refused = |expected: &str| {
        let (success, text) = start(dir.path());
        assert!(!success);
        assert!(
            text.contains("totp_key_file") && text.contains(expected),
            "{text}"
        );
        assert!(!dir.path().join("iam.sock").exists());
    };
    std::fs::set_permissions(&key, PermissionsExt::from_mode(0o644)).unwrap();
    refused("Rechte zu offen");
    std::fs::remove_file(&key).unwrap();
    refused("totp-key");
}
