//! Fresh, nonce-bound evidence that a cell has not been tampered with.
//!
//! The consumer sends a random nonce; the cell answers with a TPM quote whose `extraData`
//! commits to the challenge context, the cell's sealed-E2EE report data and that nonce,
//! over the measured-boot PCRs plus the IMA PCR, together with the IMA measurement log.
//!
//! The verdict is taken by the consumer, outside the cell: a modified cell can drop or fake
//! its own checks, but it cannot make the TPM sign a PCR 10 value that hides the hash of the
//! binary it is running, nor reuse an old quote for a new nonce.

use crate::ima::{self, ImaEntry, IMA_PCR};
use crate::{hex, unhex, verify, Result, TpmError, TpmQuote, Transport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain separator, so a challenge quote is never mistaken for an advert quote.
pub const CHALLENGE_CONTEXT: &[u8] = b"mtrxai-icell-challenge-v1";
pub const NONCE_LEN: usize = 32;

/// Data the challenge quote commits to (`extraData` = SHA-256 of this).
pub fn challenge_data(report_data: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHALLENGE_CONTEXT.len() + report_data.len() + nonce.len());
    out.extend_from_slice(CHALLENGE_CONTEXT);
    out.extend_from_slice(report_data);
    out.extend_from_slice(nonce);
    out
}

/// What `POST /mtrxai/v1/attest` returns inside its JSON body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeEvidence {
    pub quote: TpmQuote,
    /// Binary SHA-256 IMA log, hex. Read after the quote, so it may run past it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ima_log: Option<String>,
}

/// Produce challenge evidence. `ima_log` is the raw binary log when IMA is available.
pub fn produce<T: Transport + ?Sized>(
    t: &mut T,
    pcrs: &[u8],
    report_data: &[u8],
    nonce: &[u8],
    read_ima_log: impl FnOnce() -> std::io::Result<Vec<u8>>,
    with_ima: bool,
) -> Result<ChallengeEvidence> {
    if nonce.len() != NONCE_LEN {
        return Err(TpmError::Verify("challenge nonce must be 32 bytes"));
    }
    let mut selection = pcrs.to_vec();
    if with_ima && !selection.contains(&IMA_PCR) {
        selection.push(IMA_PCR);
    }
    // Quote first, read the log second: the log then covers everything the quote signed.
    let quote = crate::quote(t, &selection, &challenge_data(report_data, nonce))?;
    let ima_log = if with_ima {
        let raw = read_ima_log()?;
        if raw.len() > ima::MAX_LOG_BYTES {
            return Err(TpmError::Malformed("ima log too large"));
        }
        Some(hex(&raw))
    } else {
        None
    };
    Ok(ChallengeEvidence { quote, ima_log })
}

/// A file the consumer cares about, matched by path suffix (paths are as seen inside the
/// measuring process's mount namespace, for example `/usr/local/bin/icell`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileRule {
    pub path_suffix: String,
    /// Allowed SHA-256 file digests (hex). Empty = any, and the observed digests are
    /// returned so the consumer can pin them on first use.
    #[serde(default)]
    pub allowed: Vec<String>,
    /// Fail when the file never appears in the signed part of the log.
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengePolicy {
    /// Refuse evidence without a replayable IMA log.
    pub require_ima: bool,
    pub rules: Vec<FileRule>,
    /// Executables whose mere execution on the host means someone is inspecting processes
    /// (matched on the file name, not the path).
    pub denied_names: Vec<String>,
}

impl Default for ChallengePolicy {
    fn default() -> Self {
        Self {
            require_ima: true,
            rules: vec![
                FileRule {
                    path_suffix: "/mtrxai-icell".into(),
                    allowed: vec![],
                    required: true,
                },
                FileRule {
                    path_suffix: "/llama-server".into(),
                    allowed: vec![],
                    required: true,
                },
            ],
            denied_names: [
                "gdb",
                "gdbserver",
                "gcore",
                "strace",
                "ltrace",
                "perf",
                "bpftrace",
                "bpftool",
                "frida",
                "frida-server",
                "frida-inject",
                "lldb",
                "lldb-server",
                "rr",
                "process_vm_readv",
                "memdump",
                "avml",
                "lime",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        }
    }
}

/// What a consumer learns from valid challenge evidence (and pins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedChallenge {
    pub ak_fingerprint: String,
    /// SHA-256 over the quoted PCRs other than the IMA PCR: equals the advert quote's
    /// `pcr_digest` when the cell quotes the same boot PCRs there.
    pub boot_digest: String,
    pub boot_pcrs: Vec<u8>,
    /// IMA entries covered by the signature (0 without IMA).
    pub ima_entries: usize,
    /// Measurement violations seen (files the kernel could not hash cleanly).
    pub ima_violations: usize,
    /// (path, sha256) of every measured file matching a rule, in log order, deduplicated.
    pub cell_files: Vec<(String, String)>,
}

/// Verify challenge evidence for the cell key's `report_data` and the consumer's `nonce`.
///
/// Errors are either broken evidence ([`TpmError::Verify`] / [`TpmError::Malformed`]) or
/// a policy finding ([`TpmError::Tamper`]); both mean the cell must not get prompts.
pub fn verify_challenge(
    ev: &ChallengeEvidence,
    report_data: &[u8],
    nonce: &[u8],
    policy: &ChallengePolicy,
) -> Result<VerifiedChallenge> {
    if nonce.len() != NONCE_LEN {
        return Err(TpmError::Verify("challenge nonce must be 32 bytes"));
    }
    let vq = verify(&ev.quote, &challenge_data(report_data, nonce))?;

    let mut boot = Sha256::new();
    let mut boot_pcrs = Vec::new();
    let mut ima_value: Option<[u8; 32]> = None;
    let mut values: Vec<(u8, Vec<u8>)> = ev
        .quote
        .pcrs
        .iter()
        .map(|(i, v)| Ok((*i, unhex(v)?)))
        .collect::<Result<_>>()?;
    values.sort_by_key(|(i, _)| *i);
    for (i, v) in &values {
        if *i == IMA_PCR {
            ima_value = Some(
                v.as_slice()
                    .try_into()
                    .map_err(|_| TpmError::Malformed("pcr value size"))?,
            );
        } else {
            boot.update(v);
            boot_pcrs.push(*i);
        }
    }

    let mut out = VerifiedChallenge {
        ak_fingerprint: vq.ak_fingerprint,
        boot_digest: hex(&boot.finalize()),
        boot_pcrs,
        ima_entries: 0,
        ima_violations: 0,
        cell_files: Vec::new(),
    };

    let (Some(expected), Some(log_hex)) = (ima_value, ev.ima_log.as_deref()) else {
        if policy.require_ima {
            return Err(TpmError::Tamper(
                "evidence has no IMA PCR or no IMA log".into(),
            ));
        }
        return Ok(out);
    };
    if log_hex.len() > 2 * ima::MAX_LOG_BYTES {
        return Err(TpmError::Malformed("ima log too large"));
    }
    let entries = ima::parse_log(&unhex(log_hex)?)?;
    let n = ima::matching_prefix(&entries, IMA_PCR, &expected)
        .ok_or_else(|| TpmError::Tamper("IMA log does not replay to the signed PCR 10".into()))?;
    let signed = &entries[..n];
    out.ima_entries = n;
    out.ima_violations = signed.iter().filter(|e| e.is_violation()).count();
    appraise(signed, policy, &mut out)?;
    Ok(out)
}

fn appraise(
    entries: &[ImaEntry],
    policy: &ChallengePolicy,
    out: &mut VerifiedChallenge,
) -> Result<()> {
    for e in entries {
        let Some(name) = e.file_name.as_deref() else {
            continue;
        };
        let base = name.rsplit('/').next().unwrap_or(name);
        if policy.denied_names.iter().any(|d| d == base) {
            return Err(TpmError::Tamper(format!(
                "a process inspection tool ran on the host: {name}"
            )));
        }
        for rule in &policy.rules {
            if !name.ends_with(&rule.path_suffix) {
                continue;
            }
            let digest = e.file_digest.clone().unwrap_or_default();
            if e.file_algo.as_deref() != Some("sha256") {
                return Err(TpmError::Tamper(format!(
                    "{name} is not measured with sha256 (set ima_hash=sha256)"
                )));
            }
            if !rule.allowed.is_empty()
                && !rule.allowed.iter().any(|a| a.eq_ignore_ascii_case(&digest))
            {
                return Err(TpmError::Tamper(format!(
                    "{name} has a digest that is not allowed: {digest}"
                )));
            }
            let pair = (name.to_string(), digest);
            if !out.cell_files.contains(&pair) {
                out.cell_files.push(pair);
            }
        }
    }
    for rule in policy.rules.iter().filter(|r| r.required) {
        if !out
            .cell_files
            .iter()
            .any(|(p, _)| p.ends_with(&rule.path_suffix))
        {
            return Err(TpmError::Tamper(format!(
                "no measurement of *{} in the IMA log (is the IMA policy measuring executables?)",
                rule.path_suffix
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ima::encode_ng_entry;

    fn entries(list: &[(&[u8; 32], &str)]) -> Vec<ImaEntry> {
        let raw: Vec<u8> = list
            .iter()
            .flat_map(|(d, p)| encode_ng_entry(10, d, p).0)
            .collect();
        ima::parse_log(&raw).unwrap()
    }

    fn blank() -> VerifiedChallenge {
        VerifiedChallenge {
            ak_fingerprint: String::new(),
            boot_digest: String::new(),
            boot_pcrs: vec![],
            ima_entries: 0,
            ima_violations: 0,
            cell_files: vec![],
        }
    }

    #[test]
    fn appraisal_collects_and_requires_cell_files() {
        let policy = ChallengePolicy::default();
        let log = entries(&[
            (&[1; 32], "/usr/sbin/sshd"),
            (&[2; 32], "/usr/local/bin/mtrxai-icell"),
            (&[3; 32], "/app/llama-server"),
        ]);
        let mut out = blank();
        appraise(&log, &policy, &mut out).unwrap();
        assert_eq!(out.cell_files.len(), 2);
        assert_eq!(out.cell_files[0].1, "02".repeat(32));

        let mut out = blank();
        let err = appraise(&log[..2], &policy, &mut out).unwrap_err();
        assert!(err.to_string().contains("llama-server"));
    }

    #[test]
    fn appraisal_rejects_unlisted_digest_and_debuggers() {
        let mut policy = ChallengePolicy::default();
        policy.rules[0].allowed = vec!["aa".repeat(32)];
        let log = entries(&[
            (&[2; 32], "/usr/local/bin/mtrxai-icell"),
            (&[3; 32], "/llama-server"),
        ]);
        assert!(matches!(
            appraise(&log, &policy, &mut blank()),
            Err(TpmError::Tamper(_))
        ));

        let policy = ChallengePolicy::default();
        let log = entries(&[
            (&[2; 32], "/usr/local/bin/mtrxai-icell"),
            (&[3; 32], "/llama-server"),
            (&[4; 32], "/usr/bin/gdb"),
        ]);
        let err = appraise(&log, &policy, &mut blank()).unwrap_err();
        assert!(err.to_string().contains("gdb"));
    }

    #[test]
    fn challenge_data_is_domain_separated() {
        let a = challenge_data(b"rd", &[0; 32]);
        assert!(a.starts_with(CHALLENGE_CONTEXT));
        assert_ne!(a, challenge_data(b"rd", &[1; 32]));
    }
}
