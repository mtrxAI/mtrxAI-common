//! End-to-end against a software TPM. Skipped when `swtpm` is not installed
//! (`apt install swtpm`); set MTRXAI_REQUIRE_SWTPM=1 to make a missing swtpm fail.

use mtrxai_tpm::{quote, startup, verify, StreamTransport};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Swtpm {
    child: Child,
    port: u16,
    _dir: std::path::PathBuf,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_swtpm() -> Option<Swtpm> {
    if Command::new("swtpm").arg("--version").output().is_err() {
        assert!(
            std::env::var("MTRXAI_REQUIRE_SWTPM").is_err(),
            "swtpm required but not installed"
        );
        eprintln!("swtpm not installed; skipping");
        return None;
    }
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dir = std::env::temp_dir().join(format!("mtrxai-swtpm-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let child = Command::new("swtpm")
        .args([
            "socket",
            "--tpm2",
            "--server",
            &format!("type=tcp,port={port},bindaddr=127.0.0.1"),
            "--ctrl",
            &format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1),
            "--tpmstate",
            &format!("dir={}", dir.display()),
            "--flags",
            "not-need-init,startup-clear",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(Swtpm {
                child,
                port,
                _dir: dir,
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("swtpm did not start");
}

fn connect(tpm: &Swtpm) -> StreamTransport<TcpStream> {
    let s = TcpStream::connect(("127.0.0.1", tpm.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    StreamTransport(s)
}

#[test]
fn quote_verifies_and_pins_stably() {
    let Some(tpm) = start_swtpm() else { return };
    let mut t = connect(&tpm);
    startup(&mut t).unwrap();

    let pcrs: Vec<u8> = (0..10).collect(); // > 8 exercises multi-call PCR_Read
    let q1 = quote(&mut t, &pcrs, b"cell-key-1").unwrap();
    let v1 = verify(&q1, b"cell-key-1").unwrap();
    assert_eq!(v1.pcrs, pcrs);

    // Same TPM, same boot state, new key: same pins.
    let q2 = quote(&mut t, &pcrs, b"cell-key-2").unwrap();
    let v2 = verify(&q2, b"cell-key-2").unwrap();
    assert_eq!(v1.ak_fingerprint, v2.ak_fingerprint);
    assert_eq!(v1.pcr_digest, v2.pcr_digest);

    // Bound to the key it was made for.
    assert!(verify(&q1, b"cell-key-2").is_err());

    // Lying about a PCR value is caught.
    let mut forged = q1.clone();
    forged.pcrs[0].1 = "11".repeat(32);
    assert!(verify(&forged, b"cell-key-1").is_err());

    // Tampered attest is caught.
    let mut tampered = q1.clone();
    let last = tampered.attest.len() - 2;
    tampered.attest.replace_range(last.., "ff");
    assert!(verify(&tampered, b"cell-key-1").is_err());
}

#[test]
fn changed_boot_state_changes_the_pin() {
    let Some(tpm) = start_swtpm() else { return };
    let mut t = connect(&tpm);
    startup(&mut t).unwrap();
    let before = verify(&quote(&mut t, &[0, 7, 9], b"k").unwrap(), b"k").unwrap();

    // Extend PCR 9 (like a different kernel being measured) with tpm2-tools when present,
    // else with a raw TPM2_PCR_Extend.
    let mut cmd = Vec::new();
    cmd.extend_from_slice(&0x8002u16.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&0x0000_0182u32.to_be_bytes()); // TPM2_PCR_Extend
    cmd.extend_from_slice(&9u32.to_be_bytes());
    cmd.extend_from_slice(&9u32.to_be_bytes());
    cmd.extend_from_slice(&0x4000_0009u32.to_be_bytes());
    cmd.extend_from_slice(&[0, 0, 0, 0, 0]);
    cmd.extend_from_slice(&1u32.to_be_bytes()); // TPML_DIGEST_VALUES count
    cmd.extend_from_slice(&0x000Bu16.to_be_bytes());
    cmd.extend_from_slice(&[0xAB; 32]);
    let len = cmd.len() as u32;
    cmd[2..6].copy_from_slice(&len.to_be_bytes());
    use mtrxai_tpm::Transport;
    let resp = t.transact(&cmd).unwrap();
    assert_eq!(&resp[6..10], &[0, 0, 0, 0], "pcr extend failed");

    let after = verify(&quote(&mut t, &[0, 7, 9], b"k").unwrap(), b"k").unwrap();
    assert_eq!(before.ak_fingerprint, after.ak_fingerprint);
    assert_ne!(before.pcr_digest, after.pcr_digest);
}

#[test]
fn challenge_with_ima_log_detects_a_replaced_cell_binary() {
    use mtrxai_tpm::challenge::{produce, verify_challenge, ChallengePolicy};
    use mtrxai_tpm::ima::encode_ng_entry;
    use mtrxai_tpm::{pcr_extend, TpmError};

    let Some(tpm) = start_swtpm() else { return };
    let mut t = connect(&tpm);
    startup(&mut t).unwrap();

    // Simulate the kernel: append IMA entries and extend PCR 10 with their template digests.
    let mut log = Vec::new();
    let measure = |t: &mut StreamTransport<TcpStream>, log: &mut Vec<u8>, d: [u8; 32], p: &str| {
        let (raw, td) = encode_ng_entry(10, &d, p);
        log.extend(raw);
        pcr_extend(t, 10, &td).unwrap();
    };
    measure(&mut t, &mut log, [1; 32], "/usr/lib/systemd/systemd");
    measure(&mut t, &mut log, [2; 32], "/usr/local/bin/mtrxai-icell");
    measure(&mut t, &mut log, [3; 32], "/usr/local/bin/llama-server");

    let report = b"report-data-of-the-cell-key";
    let nonce = [7u8; 32];
    let boot = verify(&quote(&mut t, &[0, 7], report).unwrap(), report).unwrap();

    let snapshot = log.clone();
    let ev = produce(&mut t, &[0, 7], report, &nonce, || Ok(snapshot), true).unwrap();
    let mut policy = ChallengePolicy::default();
    let ok = verify_challenge(&ev, report, &nonce, &policy).unwrap();
    assert_eq!(ok.ak_fingerprint, boot.ak_fingerprint);
    assert_eq!(
        ok.boot_digest, boot.pcr_digest,
        "boot pin matches the advert pin"
    );
    assert_eq!(ok.ima_entries, 3);
    assert_eq!(ok.cell_files[0].1, "02".repeat(32));

    // Replayed for another nonce: refused.
    assert!(verify_challenge(&ev, report, &[8u8; 32], &policy).is_err());

    // A log entry measured after the quote is ignored, not an error.
    let mut longer = log.clone();
    longer.extend(encode_ng_entry(10, &[9; 32], "/usr/bin/late").0);
    let mut ev_late = ev.clone();
    ev_late.ima_log = Some(longer.iter().map(|b| format!("{b:02x}")).collect());
    assert_eq!(
        verify_challenge(&ev_late, report, &nonce, &policy)
            .unwrap()
            .ima_entries,
        3
    );

    // Hiding an entry from the log: no prefix replays to the signed PCR 10.
    let mut hidden = Vec::new();
    hidden.extend(encode_ng_entry(10, &[1; 32], "/usr/lib/systemd/systemd").0);
    hidden.extend(encode_ng_entry(10, &[3; 32], "/usr/local/bin/llama-server").0);
    let mut ev_hidden = ev.clone();
    ev_hidden.ima_log = Some(hidden.iter().map(|b| format!("{b:02x}")).collect());
    assert!(matches!(
        verify_challenge(&ev_hidden, report, &nonce, &policy),
        Err(TpmError::Tamper(_))
    ));

    // The host swaps icell for a modified build: a new digest shows up and the
    // allowlist (or a TOFU pin turned into one) rejects it.
    measure(&mut t, &mut log, [0xEE; 32], "/usr/local/bin/mtrxai-icell");
    let snapshot = log.clone();
    let ev2 = produce(&mut t, &[0, 7], report, &nonce, || Ok(snapshot), true).unwrap();
    policy.rules[0].allowed = vec!["02".repeat(32)];
    let err = verify_challenge(&ev2, report, &nonce, &policy).unwrap_err();
    assert!(matches!(err, TpmError::Tamper(_)), "{err}");
}
