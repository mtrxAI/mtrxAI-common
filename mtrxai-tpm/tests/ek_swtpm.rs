//! Endorsement certificate and credential activation against software TPMs that get their
//! certificate from a local test CA (`swtpm_setup`). Skipped without swtpm, like `swtpm.rs`.
#![cfg(feature = "ek-verify")]

use mtrxai_tpm::ek::{activate, identity, EkKind};
use mtrxai_tpm::ek_verify::{make_credential, new_secret, verify_certificate, TrustStore};
use mtrxai_tpm::{startup, StreamTransport};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Swtpm {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Swtpm {
    fn connect(&self) -> StreamTransport<TcpStream> {
        for _ in 0..200 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", self.port)) {
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                return StreamTransport(s);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("swtpm did not start");
    }

    fn trust_store(&self) -> TrustStore {
        let read = |name: &str| std::fs::read_to_string(self.dir.join("ca").join(name)).unwrap();
        TrustStore::from_pem(
            &read("swtpm-localca-rootca-cert.pem"),
            &read("issuercert.pem"),
        )
        .unwrap()
    }
}

fn setup(state: &Path, args: &[&str]) {
    let ca = state.parent().unwrap().join("ca");
    std::fs::create_dir_all(state).unwrap();
    std::fs::create_dir_all(&ca).unwrap();
    let conf = ca.join("localca.conf");
    std::fs::write(
        &conf,
        format!(
            "statedir = {0}\nsigningkey = {0}/signkey.pem\nissuercert = {0}/issuercert.pem\n\
             certserial = {0}/certserial\n",
            ca.display()
        ),
    )
    .unwrap();
    let options = ca.join("options");
    std::fs::write(
        &options,
        "--platform-manufacturer test\n--platform-version 1\n--platform-model test\n",
    )
    .unwrap();
    let setup_conf = ca.join("setup.conf");
    std::fs::write(
        &setup_conf,
        format!(
            "create_certs_tool = {}\ncreate_certs_tool_config = {}\ncreate_certs_tool_options = {}\n",
            "/usr/bin/swtpm_localca",
            conf.display(),
            options.display()
        ),
    )
    .unwrap();
    // swtpm_setup 0.7 starts swtpm twice and sometimes fails because the first one still holds
    // the lock on the state. That is a race inside the tool, so only that failure is retried.
    for attempt in 1..=5 {
        let out = Command::new("swtpm_setup")
            .args(["--tpm2", "--overwrite", "--tpmstate"])
            .arg(state)
            .arg("--config")
            .arg(&setup_conf)
            .args(args)
            .output()
            .unwrap();
        if out.status.success() {
            return;
        }
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            attempt < 5 && log.contains("Could not lock access to lockfile"),
            "{log}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn start(args: &[&str]) -> Option<Swtpm> {
    if Command::new("swtpm_setup")
        .arg("--version")
        .output()
        .is_err()
    {
        assert!(
            std::env::var("MTRXAI_REQUIRE_SWTPM").is_err(),
            "swtpm-tools required but not installed"
        );
        return None;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = std::env::temp_dir().join(format!("mtrxai-ek-{}-{port}", std::process::id()));
    let state = dir.join("state");
    setup(&state, args);
    let child = Command::new("swtpm")
        .args([
            "socket",
            "--tpm2",
            "--server",
            &format!("type=tcp,port={port},bindaddr=127.0.0.1"),
            "--ctrl",
            &format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1),
            "--tpmstate",
            &format!("dir={}", state.display()),
            "--flags",
            "not-need-init,startup-clear",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Some(Swtpm { child, dir, port })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rsa_certificate_and_activation() {
    let args = ["--create-ek-cert"];
    let Some(tpm) = start(&args) else { return };
    let mut t = tpm.connect();
    startup(&mut t).unwrap();
    let id = identity(&mut t).unwrap();
    assert_eq!(id.eks.len(), 1);
    assert_eq!(id.eks[0].kind, EkKind::Rsa2048);
    let cert = unhex(id.certificate.as_deref().unwrap());

    // A software TPM is not a manufacturer's: only its own test CA vouches for it.
    assert!(verify_certificate(&cert, &[], TrustStore::manufacturers(), now()).is_err());
    let store = tpm.trust_store();
    let ek = verify_certificate(&cert, &[], &store, now()).unwrap();
    // The root is needed, not just any certificate that comes along.
    let no_roots = TrustStore::default();
    let mut all = store.roots.clone();
    all.extend(store.intermediates.clone());
    assert!(verify_certificate(&cert, &all, &no_roots, now()).is_err());
    // A changed certificate and an expired one are refused.
    let mut forged = cert.clone();
    let middle = forged.len() / 2;
    forged[middle] ^= 1;
    assert!(verify_certificate(&forged, &[], &store, now()).is_err());
    assert!(verify_certificate(&cert, &[], &store, 0).is_err());

    let secret = new_secret().unwrap();
    let credential = make_credential(&ek, &id.ak_x, &id.ak_y, &secret).unwrap();
    assert_eq!(activate(&mut t, &credential).unwrap(), secret);
    // Nothing is left behind in the TPM: it works again and again.
    for _ in 0..5 {
        assert_eq!(activate(&mut t, &credential).unwrap(), secret);
    }

    // A quote by another TPM's key cannot borrow this certificate.
    let Some(other) = start(&args) else { return };
    let mut o = other.connect();
    startup(&mut o).unwrap();
    let other_id = identity(&mut o).unwrap();
    let borrowed = make_credential(&ek, &other_id.ak_x, &other_id.ak_y, &secret).unwrap();
    assert!(activate(&mut t, &borrowed).is_err());
    assert!(activate(&mut o, &borrowed).is_err());
}

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// swtpm makes P-384 certificates only, so issue one for the P-256 key here.
#[test]
fn ecc_activation() {
    let Some(tpm) = start(&[]) else { return };
    let mut t = tpm.connect();
    startup(&mut t).unwrap();
    let id = identity(&mut t).unwrap();
    assert_eq!(id.eks[0].kind, EkKind::P256);

    // SubjectPublicKeyInfo of a P-256 key: fixed header, then the uncompressed point.
    let mut spki = unhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
    spki.extend(unhex(&id.eks[0].key));
    let d = &tpm.dir;
    std::fs::write(d.join("ek.der"), spki).unwrap();
    openssl(
        d,
        &[
            "pkey", "-pubin", "-inform", "DER", "-in", "ek.der", "-out", "ek.pem",
        ],
    );
    openssl(
        d,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=Test TPM root",
            "-days",
            "2",
        ],
    );
    openssl(
        d,
        &[
            "req", "-new", "-key", "ca.key", "-subj", "/CN=ek", "-out", "ek.csr",
        ],
    );
    openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "ek.csr",
            "-force_pubkey",
            "ek.pem",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "1",
            "-days",
            "1",
            "-outform",
            "DER",
            "-out",
            "cert.der",
        ],
    );
    let cert = std::fs::read(d.join("cert.der")).unwrap();
    let root = std::fs::read_to_string(d.join("ca.pem")).unwrap();
    let store = TrustStore::from_pem(&root, "").unwrap();
    let ek = verify_certificate(&cert, &[], &store, now()).unwrap();
    assert_eq!(ek.root, "Test TPM root");
    for _ in 0..5 {
        let secret = new_secret().unwrap();
        let credential = make_credential(&ek, &id.ak_x, &id.ak_y, &secret).unwrap();
        assert_eq!(activate(&mut t, &credential).unwrap(), secret);
    }
}

#[test]
fn without_a_certificate_the_keys_are_listed() {
    let Some(tpm) = start(&[]) else { return };
    let mut t = tpm.connect();
    startup(&mut t).unwrap();
    let id = identity(&mut t).unwrap();
    assert_eq!(id.manufacturer, "IBM"); // libtpms
    assert!(id.certificate.is_none());
    assert_eq!(id.eks.len(), 2);
    assert_eq!(id.eks[0].key.len(), 128);
    assert_eq!(id.eks[1].key.len(), 512);
}
