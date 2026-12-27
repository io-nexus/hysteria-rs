use hy_identity::devices::target_allowed;
use hy_identity::invite::{generate_passphrase, InviteRealm};
use hy_identity::pairing::ImportOutcome;
use hy_identity::secrets::SecretStore;
use hy_identity::server::AuthMode;
use hy_identity::*;
use std::sync::Arc;

fn opts() -> InitOptions {
    InitOptions { realm_server: Some(("realm".into(), "rendezvous.example.com".into(), 443, "tok-SECRET-123".into())), ..Default::default() }
}

#[test]
fn first_start_creates_second_start_reuses() {
    let d = tempfile::tempdir().unwrap();
    let a = ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
    assert!(a.created);
    assert_eq!(a.realm_name().len(), 48);
    let b = ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
    assert!(!b.created);
    assert_eq!(a.device_id(), b.device_id());
    assert_eq!(a.realm_name(), b.realm_name());
    assert_eq!(a.cert_sha256_hex(), b.cert_sha256_hex());
    assert_eq!(b.realm_token().unwrap().unwrap().expose(), "tok-SECRET-123");
}

#[test]
fn concurrent_initialisation_yields_one_identity() {
    let d = Arc::new(tempfile::tempdir().unwrap());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let d = d.clone();
            std::thread::spawn(move || {
                let i = ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
                (i.device_id().to_string(), i.realm_name().to_string(), i.cert_sha256_hex().to_string(), i.created)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.3).count(), 1, "exactly one creator");
    assert!(results.windows(2).all(|w| (&w[0].0, &w[0].1, &w[0].2) == (&w[1].0, &w[1].1, &w[1].2)));
}

#[test]
fn concurrent_processes_yield_one_identity() {
    // Separate processes share nothing but the file system.
    let d = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let children: Vec<_> = (0..4)
        .map(|_| std::process::Command::new(&exe).args(["--exact", "child_process_helper", "--nocapture"]).env("HY_ID_DIR", d.path()).stdout(std::process::Stdio::piped()).spawn().unwrap())
        .collect();
    let mut ids = Vec::new();
    for c in children {
        let out = c.wait_with_output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        let line = s.lines().find(|l| l.starts_with("ID=")).expect("child printed id").to_string();
        ids.push(line);
    }
    assert!(ids.windows(2).all(|w| w[0] == w[1]), "{ids:?}");
}

#[test]
fn child_process_helper() {
    if let Ok(dir) = std::env::var("HY_ID_DIR") {
        let i = ServerIdentity::load_or_create(std::path::Path::new(&dir), &opts()).unwrap();
        println!("ID={} {} {}", i.device_id(), i.realm_name(), i.cert_sha256_hex());
    }
}

#[test]
fn corrupt_state_is_an_error_and_left_untouched() {
    let d = tempfile::tempdir().unwrap();
    ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
    let p = d.path().join("identity.json");
    std::fs::write(&p, b"{ not json").unwrap();
    let err = ServerIdentity::load_or_create(d.path(), &opts()).unwrap_err();
    assert!(matches!(err, IdentityError::Corrupt { .. }), "{err}");
    assert_eq!(std::fs::read(&p).unwrap(), b"{ not json");
}

#[test]
fn missing_or_swapped_key_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
    let other = tempfile::tempdir().unwrap();
    ServerIdentity::load_or_create(other.path(), &opts()).unwrap();
    std::fs::copy(other.path().join("tls/key.pem"), d.path().join("tls/key.pem")).unwrap();
    assert!(matches!(ServerIdentity::load(d.path()), Err(IdentityError::Corrupt { .. })));
    std::fs::remove_file(d.path().join("tls/key.pem")).unwrap();
    assert!(matches!(ServerIdentity::load(d.path()), Err(IdentityError::Corrupt { .. })));
}

#[test]
fn explicit_reset_creates_new_identity_and_keeps_backup() {
    let d = tempfile::tempdir().unwrap();
    let a = ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
    let b = ServerIdentity::reset(d.path(), &opts()).unwrap();
    assert_ne!(a.device_id(), b.device_id());
    assert_ne!(a.realm_name(), b.realm_name());
    assert_ne!(a.cert_sha256_hex(), b.cert_sha256_hex());
    let backups = std::fs::read_dir(d.path()).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("identity.json.bak-")).count();
    assert_eq!(backups, 1);
}

#[test]
fn certificate_rotation_keeps_id_and_realm() {
    let d = tempfile::tempdir().unwrap();
    let mut a = ServerIdentity::load_or_create(d.path(), &opts()).unwrap();
    let (id, realm, fp) = (a.device_id().to_string(), a.realm_name().to_string(), a.cert_sha256_hex().to_string());
    a.rotate_certificate(&[]).unwrap();
    let b = ServerIdentity::load(d.path()).unwrap();
    assert_eq!((b.device_id(), b.realm_name()), (id.as_str(), realm.as_str()));
    assert_ne!(b.cert_sha256_hex(), fp);
}

#[test]
fn user_chosen_realm_name_is_validated() {
    let d = tempfile::tempdir().unwrap();
    let mut o = opts();
    o.realm_name = Some("home".into());
    assert!(ServerIdentity::load_or_create(d.path(), &o).is_err());
    o.realm_name = Some("my-cabin-1f3a8c2e9b".into());
    assert_eq!(ServerIdentity::load_or_create(d.path(), &o).unwrap().realm_name(), "my-cabin-1f3a8c2e9b");
}

#[cfg(unix)]
#[test]
fn private_files_and_no_secrets_in_records() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let mut o = opts();
    o.auth_mode = AuthMode::Password;
    let i = ServerIdentity::load_or_create(d.path(), &o).unwrap();
    for f in ["identity.json", "tls/key.pem", "tls/cert.pem"] {
        assert_eq!(std::fs::metadata(d.path().join(f)).unwrap().permissions().mode() & 0o077, 0, "{f}");
    }
    assert_eq!(std::fs::metadata(d.path()).unwrap().permissions().mode() & 0o077, 0);
    let identity_json = std::fs::read_to_string(d.path().join("identity.json")).unwrap();
    let pw = i.shared_password().unwrap().unwrap();
    assert!(!identity_json.contains("tok-SECRET-123"));
    assert!(!identity_json.contains(pw.expose()));
    let dbg = format!("{i:?}");
    assert!(!dbg.contains("PRIVATE KEY") && !dbg.contains("tok-SECRET-123"));
}

#[test]
fn device_registry_add_verify_revoke() {
    let d = tempfile::tempdir().unwrap();
    let reg = DeviceRegistry::open(d.path().join("devices.json"));
    let a = reg.add("laptop", vec!["127.0.0.1:5900".into()]).unwrap();
    let b = reg.add("phone", vec!["*".into()]).unwrap();
    assert_eq!(reg.verify(&a.auth).as_deref(), Some(a.id.as_str()));
    assert_eq!(reg.verify(&b.auth).as_deref(), Some(b.id.as_str()));
    assert_eq!(reg.verify(&format!("{}:wrong", a.id)), None);
    assert!(reg.allows(&a.id, "127.0.0.1:5900"));
    assert!(!reg.allows(&a.id, "127.0.0.1:22"));
    reg.revoke(&a.id).unwrap();
    assert_eq!(reg.verify(&a.auth), None, "revoked device rejected");
    assert_eq!(reg.verify(&b.auth).as_deref(), Some(b.id.as_str()), "other device unaffected");
    let file = std::fs::read_to_string(d.path().join("devices.json")).unwrap();
    assert!(!file.contains(a.auth.split_once(':').unwrap().1));
}

#[test]
fn target_patterns() {
    let p = vec!["127.0.0.1:5900".to_string(), "*:22".to_string(), "[::1]:*".to_string()];
    assert!(target_allowed(&p, "127.0.0.1:5900"));
    assert!(target_allowed(&p, "10.0.0.1:22"));
    assert!(target_allowed(&p, "[::1]:80"));
    assert!(!target_allowed(&p, "127.0.0.1:5901"));
    assert!(!target_allowed(&[], "127.0.0.1:5900"));
}

fn sample_invite() -> Invite {
    Invite {
        v: 1,
        server_device_id: "s-0011223344556677".into(),
        server_label: "office".into(),
        cert_sha256: "ab".repeat(32),
        realm: Some(InviteRealm { scheme: "realm".into(), host: "rv.example.com".into(), port: 443, name: "n".repeat(48), token: "tok-SECRET-123".into() }),
        direct: vec![],
        auth: "c-1:supersecret".into(),
        client_device_id: Some("c-1".into()),
        stun: vec![],
        salamander: None,
    }
}

#[test]
fn invite_seal_open() {
    let inv = sample_invite();
    let pass = generate_passphrase();
    let sealed = inv.seal(&pass).unwrap();
    assert!(!sealed.contains("supersecret") && !sealed.contains("tok-SECRET"));
    assert_eq!(Invite::open(&sealed, &pass).unwrap(), inv);
    assert!(matches!(Invite::open(&sealed, "wrong-passphrase-123"), Err(IdentityError::InviteDecrypt)));
    let mut tampered = sealed.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(Invite::open(&tampered, &pass).is_err());
    assert!(!format!("{inv:?}").contains("supersecret"));
}

#[test]
fn pairing_import_stores_refs_and_refuses_new_certificate() {
    let d = tempfile::tempdir().unwrap();
    let store = PairingStore::new(d.path());
    let inv = sample_invite();
    let (rec, o) = store.import(&inv, false).unwrap();
    assert_eq!(o, ImportOutcome::New);
    let json = std::fs::read_to_string(d.path().join("peers/s-0011223344556677.json")).unwrap();
    assert!(!json.contains("supersecret") && !json.contains("tok-SECRET"));
    assert_eq!(store.resolve(&rec.auth_ref).unwrap().expose(), "c-1:supersecret");
    // Re-import with the same certificate refreshes.
    assert_eq!(store.import(&inv, false).unwrap().1, ImportOutcome::Updated);
    // A different certificate is refused unless explicitly allowed.
    let mut changed = inv.clone();
    changed.cert_sha256 = "cd".repeat(32);
    assert!(matches!(store.import(&changed, false), Err(IdentityError::CertificateMismatch { .. })));
    assert_eq!(store.get(&inv.server_device_id).unwrap().trust.certificate_sha256, inv.cert_sha256);
    assert_eq!(store.import(&changed, true).unwrap().1, ImportOutcome::CertificateReplaced);
    // A reference copied to another machine does not resolve there.
    let other = PairingStore::new(tempfile::tempdir().unwrap().path());
    assert!(other.secrets().get(&rec.auth_ref).is_err());
}
