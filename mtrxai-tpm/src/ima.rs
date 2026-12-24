//! Linux IMA (Integrity Measurement Architecture) binary measurement log.
//!
//! With an IMA policy such as `ima_policy=tcb`, the kernel hashes every program and library
//! before it runs, appends an entry to the measurement log and extends that entry's template
//! digest into PCR 10. Root cannot remove an entry or rewind the PCR, so a verifier that
//! replays the log and gets the PCR value the TPM signed knows every executable that ran
//! since boot, including a modified icell or llama-server.
//!
//! The parser reads the per-bank SHA-256 log
//! (`/sys/kernel/security/ima/binary_runtime_measurements_sha256`, kernel 5.12+), where each
//! template digest is SHA-256 over the template data. Only the `ima-ng` / `ima-sig` /
//! `ima-modsig` templates carry a file digest and path; other entries are still replayed.

use crate::{hex, Result, TpmError};
use sha2::{Digest, Sha256};

/// PCR that IMA extends by default.
pub const IMA_PCR: u8 = 10;
/// Upper bound on a log we are willing to parse (a busy host logs ~200 bytes per entry).
pub const MAX_LOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_NAME: usize = 255;
const MAX_TEMPLATE_DATA: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImaEntry {
    pub pcr: u32,
    /// SHA-256 template digest; all zeros marks a measurement violation.
    pub template_digest: [u8; 32],
    pub template: String,
    /// `sha256`, `sha1`, … for ima-ng style templates.
    pub file_algo: Option<String>,
    /// File digest, hex.
    pub file_digest: Option<String>,
    /// Path as the measuring process saw it (inside its mount namespace).
    pub file_name: Option<String>,
}

impl ImaEntry {
    /// A zero template digest means the kernel could not measure a file (for example it was
    /// open for write while being executed). It extends 0xFF.. into the PCR.
    pub fn is_violation(&self) -> bool {
        self.template_digest.iter().all(|b| *b == 0)
    }
}

/// Parse a binary SHA-256 IMA log (little-endian fields, as written by x86/arm64 kernels).
///
/// Every non-violation entry's template digest is checked against its template data, so a
/// path or file digest cannot be changed without changing the replayed PCR.
pub fn parse_log(bytes: &[u8]) -> Result<Vec<ImaEntry>> {
    if bytes.len() > MAX_LOG_BYTES {
        return Err(TpmError::Malformed("ima log too large"));
    }
    let mut r = Le {
        data: bytes,
        pos: 0,
    };
    let mut out = Vec::new();
    while r.pos < bytes.len() {
        let pcr = r.u32()?;
        let template_digest: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
        let name_len = r.u32()? as usize;
        if name_len > MAX_NAME {
            return Err(TpmError::Malformed("ima template name length"));
        }
        let template = String::from_utf8(r.take(name_len)?.to_vec())
            .map_err(|_| TpmError::Malformed("ima template name"))?;
        let data_len = r.u32()? as usize;
        if data_len > MAX_TEMPLATE_DATA {
            return Err(TpmError::Malformed("ima template data length"));
        }
        let data = r.take(data_len)?;
        let entry_is_violation = template_digest.iter().all(|b| *b == 0);
        if !entry_is_violation && Sha256::digest(data).as_slice() != template_digest {
            return Err(TpmError::Verify(
                "ima template digest does not match its data",
            ));
        }
        let (file_algo, file_digest, file_name) =
            if template.starts_with("ima-") && template != "ima" {
                parse_ng_fields(data)?
            } else {
                (None, None, None)
            };
        out.push(ImaEntry {
            pcr,
            template_digest,
            template,
            file_algo,
            file_digest,
            file_name,
        });
    }
    Ok(out)
}

type NgFields = (Option<String>, Option<String>, Option<String>);

/// `ima-ng` data: [len][algo ":" NUL digest][len][path NUL] (+ more fields for ima-sig).
fn parse_ng_fields(data: &[u8]) -> Result<NgFields> {
    let mut r = Le { data, pos: 0 };
    let dlen = r.u32()? as usize;
    let d = r.take(dlen)?;
    let colon = d
        .iter()
        .position(|b| *b == b':')
        .ok_or(TpmError::Malformed("ima digest field"))?;
    let algo = std::str::from_utf8(&d[..colon])
        .map_err(|_| TpmError::Malformed("ima digest algorithm"))?
        .to_string();
    // ":" is followed by a NUL, then the raw digest.
    if d.get(colon + 1) != Some(&0) {
        return Err(TpmError::Malformed("ima digest field"));
    }
    let digest = hex(&d[colon + 2..]);
    let nlen = r.u32()? as usize;
    let n = r.take(nlen)?;
    let n = n.strip_suffix(&[0]).unwrap_or(n);
    let name = String::from_utf8_lossy(n).into_owned();
    Ok((Some(algo), Some(digest), Some(name)))
}

/// Value of `pcr` after replaying `entries` from an all-zero PCR.
pub fn replay(entries: &[ImaEntry], pcr: u8) -> [u8; 32] {
    replay_prefixes(entries, pcr)
        .last()
        .copied()
        .unwrap_or([0u8; 32])
}

/// PCR value after each entry (index i = value after entries[..=i]); entries for other
/// PCRs repeat the previous value so the indexes line up with `entries`.
fn replay_prefixes(entries: &[ImaEntry], pcr: u8) -> Vec<[u8; 32]> {
    let mut value = [0u8; 32];
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        if e.pcr == pcr as u32 {
            let extend = if e.is_violation() {
                [0xFF; 32]
            } else {
                e.template_digest
            };
            let mut h = Sha256::new();
            h.update(value);
            h.update(extend);
            value = h.finalize().into();
        }
        out.push(value);
    }
    out
}

/// Number of leading entries whose replay gives `expected`. The cell quotes first and reads
/// the log afterwards, so the log may hold entries added after the quote: those are not
/// covered by the signature and are dropped.
pub fn matching_prefix(entries: &[ImaEntry], pcr: u8, expected: &[u8; 32]) -> Option<usize> {
    if *expected == [0u8; 32] {
        return Some(0);
    }
    replay_prefixes(entries, pcr)
        .iter()
        .position(|v| v == expected)
        .map(|i| i + 1)
}

/// Serialise entries back to the binary log format (used by tests and simulators).
pub fn encode_ng_entry(pcr: u32, file_digest: &[u8; 32], path: &str) -> (Vec<u8>, [u8; 32]) {
    let mut data = Vec::new();
    let mut digest_field = b"sha256:\0".to_vec();
    digest_field.extend_from_slice(file_digest);
    data.extend_from_slice(&(digest_field.len() as u32).to_le_bytes());
    data.extend_from_slice(&digest_field);
    let mut name = path.as_bytes().to_vec();
    name.push(0);
    data.extend_from_slice(&(name.len() as u32).to_le_bytes());
    data.extend_from_slice(&name);
    let template_digest: [u8; 32] = Sha256::digest(&data).into();

    let mut out = Vec::new();
    out.extend_from_slice(&pcr.to_le_bytes());
    out.extend_from_slice(&template_digest);
    out.extend_from_slice(&6u32.to_le_bytes());
    out.extend_from_slice(b"ima-ng");
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&data);
    (out, template_digest)
}

struct Le<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Le<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or(TpmError::Malformed("ima log truncated"))?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(entries: &[(&[u8; 32], &str)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|(d, p)| encode_ng_entry(10, d, p).0)
            .collect()
    }

    #[test]
    fn parses_and_replays() {
        let raw = log(&[(&[1; 32], "/usr/bin/a"), (&[2; 32], "/usr/local/bin/icell")]);
        let entries = parse_log(&raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[1].file_name.as_deref(),
            Some("/usr/local/bin/icell")
        );
        assert_eq!(
            entries[1].file_digest.as_deref(),
            Some("02".repeat(32).as_str())
        );
        assert_eq!(entries[1].file_algo.as_deref(), Some("sha256"));

        let mut v = [0u8; 32];
        for e in &entries {
            let mut h = Sha256::new();
            h.update(v);
            h.update(e.template_digest);
            v = h.finalize().into();
        }
        assert_eq!(replay(&entries, 10), v);
        assert_eq!(matching_prefix(&entries, 10, &v), Some(2));
        let first = replay(&entries[..1], 10);
        assert_eq!(matching_prefix(&entries, 10, &first), Some(1));
        assert_eq!(matching_prefix(&entries, 10, &[9; 32]), None);
    }

    #[test]
    fn edited_entry_is_rejected() {
        let mut raw = log(&[(&[1; 32], "/usr/local/bin/icell")]);
        let last = raw.len() - 2;
        raw[last] ^= 1; // change one byte of the path
        assert!(parse_log(&raw).is_err());
    }

    #[test]
    fn violation_extends_ff() {
        let (mut raw, _) = encode_ng_entry(10, &[1; 32], "/tmp/x");
        raw[4..36].fill(0);
        let entries = parse_log(&raw).unwrap();
        assert!(entries[0].is_violation());
        let mut h = Sha256::new();
        h.update([0u8; 32]);
        h.update([0xFF; 32]);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(replay(&entries, 10), expected);
    }

    #[test]
    fn truncated_log_is_rejected() {
        let raw = log(&[(&[1; 32], "/a")]);
        assert!(parse_log(&raw[..raw.len() - 1]).is_err());
    }
}
