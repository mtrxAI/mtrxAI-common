//! Sealed inference envelopes (`mtrxai-sealed-v1`).
//!
//! The consumer encrypts each inference request straight to an X25519 key that
//! lives only in the memory of the inference cell (icell). The peer that hosts
//! the cell relays opaque bytes: it can see sizes and timing, but not prompts or
//! completions. Responses stream back as authenticated, ordered frames that only
//! the consumer can open, with an explicit end frame so truncation is detected.
//!
//! Key schedule (per request):
//!
//! ```text
//! shared   = X25519(cell_secret, consumer_ephemeral_public)      // rejected if non-contributory
//! req_key  = HKDF-SHA256(salt = PROTOCOL, ikm = shared, info = "req"  || epk || cell_pk)
//! resp_key = HKDF-SHA256(salt = PROTOCOL, ikm = shared, info = "resp" || epk || cell_pk)
//! request  = ChaCha20-Poly1305(req_key, random nonce, aad = PROTOCOL|req|key_id)
//! frame i  = ChaCha20-Poly1305(resp_key, nonce = 0u32 || i as u64 BE, aad = PROTOCOL|resp|i|final)
//! ```
//!
//! Wire format of the response body: a sequence of `u32` big-endian length
//! prefixes followed by that many bytes of ciphertext. Frame 0 carries a JSON
//! [`ResponseHead`], following frames carry body bytes, and the last frame is an
//! empty plaintext sealed with `final = 1`.
//!
//! What this does **not** give you on its own: proof that the public key really
//! belongs to an unmodified icell. Without remote attestation (see
//! [`attestation_report_data`]) a hostile host can still swap the key it
//! advertises. Treat the key as trusted only when it arrives with verified TEE
//! evidence, or over a channel the host operator cannot tamper with.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Protocol label, also used as HKDF salt and AEAD domain separator.
pub const PROTOCOL: &str = "mtrxai-sealed-v1";
/// Content type of a sealed request body ([`SealedRequest`] as JSON).
pub const REQUEST_CONTENT_TYPE: &str = "application/vnd.mtrxai.sealed+json";
/// Content type of a sealed response body (length-prefixed frames).
pub const RESPONSE_CONTENT_TYPE: &str = "application/vnd.mtrxai.sealed-stream";
/// Largest ciphertext frame accepted by [`ResponseOpener`] (plaintext + 16-byte tag).
pub const MAX_FRAME_LEN: usize = 1024 * 1024 + 16;
/// Largest plaintext chunk a [`ResponseSealer`] puts in one frame.
pub const MAX_FRAME_PLAINTEXT: usize = 1024 * 1024;

const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum SealedError {
    #[error("unsupported sealed protocol version {0}")]
    Version(u8),
    #[error("unknown or expired cell key id")]
    UnknownKey,
    #[error("malformed sealed envelope: {0}")]
    Malformed(&'static str),
    #[error("non-contributory key exchange rejected")]
    WeakKey,
    #[error("authentication failed")]
    Auth,
    #[error("frame too large")]
    FrameTooLarge,
    #[error("data after final frame")]
    TrailingData,
    #[error("stream ended before final frame")]
    Truncated,
    #[error("frame counter exhausted")]
    CounterExhausted,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SealedError>;

/// Sealed request envelope sent by the consumer (JSON body of `POST /mtrxai/v1/sealed`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedRequest {
    /// Protocol version, always `1`.
    pub v: u8,
    /// Key id of the cell public key the request was sealed to.
    pub key_id: String,
    /// Consumer ephemeral X25519 public key (base64, 32 bytes).
    pub epk: String,
    /// AEAD nonce (base64, 12 bytes).
    pub nonce: String,
    /// Ciphertext of the JSON-encoded [`InnerRequest`] (base64).
    pub ct: String,
}

/// The plaintext HTTP request carried inside a [`SealedRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InnerRequest {
    /// HTTP method, e.g. `POST`.
    pub method: String,
    /// Path and optional query on the inference API, e.g. `/v1/chat/completions`.
    pub path: String,
    /// Optional `Content-Type` for `body`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Request body, base64.
    #[serde(default)]
    pub body: String,
    /// Random padding the consumer may add to hide the true request length. Ignored.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pad: String,
}

impl InnerRequest {
    /// Convenience constructor for a JSON request body.
    pub fn json(method: &str, path: &str, body: &[u8]) -> Self {
        Self {
            method: method.to_string(),
            path: path.to_string(),
            content_type: Some("application/json".to_string()),
            body: B64.encode(body),
            pad: String::new(),
        }
    }

    /// Decode the base64 body.
    pub fn body_bytes(&self) -> Result<Vec<u8>> {
        B64.decode(self.body.as_bytes())
            .map_err(|_| SealedError::Malformed("body is not base64"))
    }

    /// Add `len` bytes of random padding (base64 encoded).
    pub fn with_padding(mut self, len: usize) -> Self {
        let mut pad = vec![0u8; len];
        OsRng.fill_bytes(&mut pad);
        self.pad = B64.encode(pad);
        self
    }
}

/// First frame of a sealed response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// Event produced by [`ResponseOpener::push`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseEvent {
    Head(ResponseHead),
    Data(Vec<u8>),
    End,
}

/// Stable short id for a cell public key: first 8 bytes of SHA-256, hex.
pub fn key_id_for(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// 64-byte value a cell puts in the `report_data` of its TEE quote (TDX / SEV-SNP)
/// so a verifier can bind the attested measurement to this exact public key.
pub fn attestation_report_data(public_key: &[u8; 32]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"mtrxai-icell-attest-v1");
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Base64 helpers so callers don't need their own base64 dependency.
pub fn encode_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn decode_public_key_b64(value: &str) -> Result<[u8; 32]> {
    decode_fixed::<32>(value, "public key must be 32 bytes of base64")
}

fn decode_fixed<const N: usize>(value: &str, what: &'static str) -> Result<[u8; N]> {
    let raw = B64
        .decode(value.trim().as_bytes())
        .map_err(|_| SealedError::Malformed(what))?;
    raw.try_into().map_err(|_| SealedError::Malformed(what))
}

struct SessionKeys {
    req: Zeroizing<[u8; 32]>,
    resp: Zeroizing<[u8; 32]>,
}

fn derive_keys(shared: &[u8; 32], epk: &[u8; 32], cell_pk: &[u8; 32]) -> SessionKeys {
    let hk = Hkdf::<Sha256>::new(Some(PROTOCOL.as_bytes()), shared);
    let mut req = Zeroizing::new([0u8; 32]);
    let mut resp = Zeroizing::new([0u8; 32]);
    let info_req = [b"req".as_slice(), epk, cell_pk].concat();
    let info_resp = [b"resp".as_slice(), epk, cell_pk].concat();
    hk.expand(&info_req, req.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    hk.expand(&info_resp, resp.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    SessionKeys { req, resp }
}

fn request_aad(key_id: &str) -> Vec<u8> {
    format!("{PROTOCOL}|req|{key_id}").into_bytes()
}

fn frame_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn frame_aad(counter: u64, is_final: bool) -> Vec<u8> {
    let mut aad = format!("{PROTOCOL}|resp|").into_bytes();
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

// ---------------------------------------------------------------------------
// Cell side
// ---------------------------------------------------------------------------

/// X25519 key pair held in icell memory. Never serialised; the secret is
/// zeroised on drop.
pub struct CellKeyPair {
    secret: StaticSecret,
    public: [u8; 32],
    key_id: String,
}

impl CellKeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret).to_bytes();
        let key_id = key_id_for(&public);
        Self {
            secret,
            public,
            key_id,
        }
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(self.public)
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Decrypt a sealed request. Returns the inner request and a sealer bound to
    /// the same session for the response.
    pub fn open_request(&self, sealed: &SealedRequest) -> Result<(InnerRequest, ResponseSealer)> {
        if sealed.v != 1 {
            return Err(SealedError::Version(sealed.v));
        }
        if sealed.key_id != self.key_id {
            return Err(SealedError::UnknownKey);
        }
        let epk = decode_fixed::<32>(&sealed.epk, "epk must be 32 bytes")?;
        let nonce = decode_fixed::<12>(&sealed.nonce, "nonce must be 12 bytes")?;
        let ct = B64
            .decode(sealed.ct.as_bytes())
            .map_err(|_| SealedError::Malformed("ct is not base64"))?;

        let shared = self.secret.diffie_hellman(&PublicKey::from(epk));
        if !shared.was_contributory() {
            return Err(SealedError::WeakKey);
        }
        let keys = derive_keys(shared.as_bytes(), &epk, &self.public);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(keys.req.as_ref()));
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &request_aad(&self.key_id),
                    },
                )
                .map_err(|_| SealedError::Auth)?,
        );
        let inner: InnerRequest = serde_json::from_slice(&plain)?;
        Ok((inner, ResponseSealer::new(keys.resp)))
    }
}

/// Seals response frames for one request (cell side).
pub struct ResponseSealer {
    cipher: ChaCha20Poly1305,
    counter: u64,
    finished: bool,
}

impl ResponseSealer {
    fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(key.as_ref())),
            counter: 0,
            finished: false,
        }
    }

    fn seal(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>> {
        if self.finished {
            return Err(SealedError::TrailingData);
        }
        if self.counter == u64::MAX {
            return Err(SealedError::CounterExhausted);
        }
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&frame_nonce(self.counter)),
                Payload {
                    msg: plaintext,
                    aad: &frame_aad(self.counter, is_final),
                },
            )
            .map_err(|_| SealedError::Auth)?;
        self.counter += 1;
        self.finished = is_final;
        let mut out = Vec::with_capacity(4 + ct.len());
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Frame 0: status and content type.
    pub fn head(&mut self, head: &ResponseHead) -> Result<Vec<u8>> {
        if self.counter != 0 {
            return Err(SealedError::Malformed("head must be the first frame"));
        }
        let json = serde_json::to_vec(head)?;
        self.seal(&json, false)
    }

    /// Body bytes, split into frames of at most [`MAX_FRAME_PLAINTEXT`].
    pub fn data(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        if self.counter == 0 {
            return Err(SealedError::Malformed("head frame must come first"));
        }
        let mut out = Vec::new();
        for chunk in bytes.chunks(MAX_FRAME_PLAINTEXT) {
            out.extend(self.seal(chunk, false)?);
        }
        Ok(out)
    }

    /// Terminating frame. Without it the consumer reports [`SealedError::Truncated`].
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        if self.counter == 0 {
            return Err(SealedError::Malformed("head frame must come first"));
        }
        self.seal(&[], true)
    }
}

// ---------------------------------------------------------------------------
// Consumer side
// ---------------------------------------------------------------------------

/// Seal `inner` to a cell public key. Returns the envelope to send and an
/// opener for the streamed response.
pub fn seal_request(
    cell_public_key: &[u8; 32],
    inner: &InnerRequest,
) -> Result<(SealedRequest, ResponseOpener)> {
    let ephemeral = StaticSecret::random_from_rng(OsRng);
    let epk = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*cell_public_key));
    if !shared.was_contributory() {
        return Err(SealedError::WeakKey);
    }
    let keys = derive_keys(shared.as_bytes(), &epk, cell_public_key);
    let key_id = key_id_for(cell_public_key);

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let plain = Zeroizing::new(serde_json::to_vec(inner)?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(keys.req.as_ref()));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &request_aad(&key_id),
            },
        )
        .map_err(|_| SealedError::Auth)?;

    Ok((
        SealedRequest {
            v: 1,
            key_id,
            epk: B64.encode(epk),
            nonce: B64.encode(nonce),
            ct: B64.encode(ct),
        },
        ResponseOpener::new(keys.resp),
    ))
}

/// Incremental decoder for a sealed response stream (consumer side).
pub struct ResponseOpener {
    cipher: ChaCha20Poly1305,
    counter: u64,
    buf: Vec<u8>,
    finished: bool,
}

impl ResponseOpener {
    fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(key.as_ref())),
            counter: 0,
            buf: Vec::new(),
            finished: false,
        }
    }

    /// Feed raw bytes from the wire; returns every event that became complete.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<ResponseEvent>> {
        if self.finished && !bytes.is_empty() {
            return Err(SealedError::TrailingData);
        }
        self.buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes(self.buf[..4].try_into().expect("4 bytes")) as usize;
            if !(TAG_LEN..=MAX_FRAME_LEN).contains(&len) {
                return Err(SealedError::FrameTooLarge);
            }
            if self.buf.len() < 4 + len {
                break;
            }
            if self.finished {
                return Err(SealedError::TrailingData);
            }
            let frame: Vec<u8> = self.buf.drain(..4 + len).skip(4).collect();
            events.push(self.open_frame(&frame)?);
        }
        if self.finished && !self.buf.is_empty() {
            return Err(SealedError::TrailingData);
        }
        Ok(events)
    }

    fn open_frame(&mut self, frame: &[u8]) -> Result<ResponseEvent> {
        let nonce = frame_nonce(self.counter);
        // Try as a regular frame first, then as the final frame.
        for is_final in [false, true] {
            if let Ok(plain) = self.cipher.decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: frame,
                    aad: &frame_aad(self.counter, is_final),
                },
            ) {
                let index = self.counter;
                self.counter += 1;
                if is_final {
                    if index == 0 || !plain.is_empty() {
                        return Err(SealedError::Malformed("bad final frame"));
                    }
                    self.finished = true;
                    return Ok(ResponseEvent::End);
                }
                if index == 0 {
                    return Ok(ResponseEvent::Head(serde_json::from_slice(&plain)?));
                }
                return Ok(ResponseEvent::Data(plain));
            }
        }
        Err(SealedError::Auth)
    }

    /// Call when the transport closes. Errors if the final frame never arrived.
    pub fn finish(&self) -> Result<()> {
        if self.finished && self.buf.is_empty() {
            Ok(())
        } else {
            Err(SealedError::Truncated)
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip_frames(sealer: &mut ResponseSealer, body: &[u8]) -> Vec<u8> {
        let mut wire = sealer
            .head(&ResponseHead {
                status: 200,
                content_type: Some("text/event-stream".into()),
            })
            .unwrap();
        wire.extend(sealer.data(body).unwrap());
        wire.extend(sealer.finish().unwrap());
        wire
    }

    #[test]
    fn request_and_response_round_trip() {
        let cell = CellKeyPair::generate();
        let inner = InnerRequest::json("POST", "/v1/chat/completions", br#"{"model":"m"}"#)
            .with_padding(17);
        let (sealed, mut opener) = seal_request(cell.public_key(), &inner).unwrap();
        assert_eq!(sealed.key_id, cell.key_id());

        let (opened, mut sealer) = cell.open_request(&sealed).unwrap();
        assert_eq!(opened, inner);
        assert_eq!(opened.body_bytes().unwrap(), br#"{"model":"m"}"#);

        let wire = round_trip_frames(&mut sealer, b"data: hello\n\n");
        // Feed one byte at a time to exercise buffering.
        let mut events = Vec::new();
        for b in &wire {
            events.extend(opener.push(std::slice::from_ref(b)).unwrap());
        }
        opener.finish().unwrap();
        assert_eq!(
            events,
            vec![
                ResponseEvent::Head(ResponseHead {
                    status: 200,
                    content_type: Some("text/event-stream".into())
                }),
                ResponseEvent::Data(b"data: hello\n\n".to_vec()),
                ResponseEvent::End,
            ]
        );
    }

    #[test]
    fn other_cell_cannot_open() {
        let cell = CellKeyPair::generate();
        let other = CellKeyPair::generate();
        let (mut sealed, _) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        assert!(matches!(
            other.open_request(&sealed),
            Err(SealedError::UnknownKey)
        ));
        sealed.key_id = other.key_id().to_string();
        assert!(matches!(
            other.open_request(&sealed),
            Err(SealedError::Auth)
        ));
    }

    #[test]
    fn tampered_request_is_rejected() {
        let cell = CellKeyPair::generate();
        let (mut sealed, _) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        let mut ct = B64.decode(&sealed.ct).unwrap();
        ct[0] ^= 1;
        sealed.ct = B64.encode(ct);
        assert!(matches!(cell.open_request(&sealed), Err(SealedError::Auth)));
    }

    #[test]
    fn low_order_ephemeral_key_is_rejected() {
        let cell = CellKeyPair::generate();
        let (mut sealed, _) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        sealed.epk = B64.encode([0u8; 32]);
        assert!(matches!(
            cell.open_request(&sealed),
            Err(SealedError::WeakKey)
        ));
    }

    #[test]
    fn truncated_response_is_detected() {
        let cell = CellKeyPair::generate();
        let (sealed, mut opener) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        let (_, mut sealer) = cell.open_request(&sealed).unwrap();
        let mut wire = sealer
            .head(&ResponseHead {
                status: 200,
                content_type: None,
            })
            .unwrap();
        wire.extend(sealer.data(b"partial").unwrap());
        opener.push(&wire).unwrap();
        assert!(matches!(opener.finish(), Err(SealedError::Truncated)));
    }

    #[test]
    fn reordered_or_dropped_frames_fail() {
        let cell = CellKeyPair::generate();
        let (sealed, mut opener) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        let (_, mut sealer) = cell.open_request(&sealed).unwrap();
        let head = sealer
            .head(&ResponseHead {
                status: 200,
                content_type: None,
            })
            .unwrap();
        let _dropped = sealer.data(b"one").unwrap();
        let two = sealer.data(b"two").unwrap();
        opener.push(&head).unwrap();
        assert!(matches!(opener.push(&two), Err(SealedError::Auth)));
    }

    #[test]
    fn data_after_final_frame_is_rejected() {
        let cell = CellKeyPair::generate();
        let (sealed, mut opener) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        let (_, mut sealer) = cell.open_request(&sealed).unwrap();
        let mut wire = round_trip_frames(&mut sealer, b"ok");
        wire.extend_from_slice(&[0, 0, 0, 16]);
        assert!(matches!(opener.push(&wire), Err(SealedError::TrailingData)));
    }

    #[test]
    fn large_body_is_split_into_frames() {
        let cell = CellKeyPair::generate();
        let (sealed, mut opener) = seal_request(
            cell.public_key(),
            &InnerRequest::json("POST", "/v1/x", b"{}"),
        )
        .unwrap();
        let (_, mut sealer) = cell.open_request(&sealed).unwrap();
        let body = vec![7u8; MAX_FRAME_PLAINTEXT * 2 + 5];
        let wire = round_trip_frames(&mut sealer, &body);
        let events = opener.push(&wire).unwrap();
        opener.finish().unwrap();
        let data: Vec<u8> = events
            .into_iter()
            .filter_map(|e| match e {
                ResponseEvent::Data(d) => Some(d),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(data, body);
    }

    #[test]
    fn report_data_binds_public_key() {
        let a = CellKeyPair::generate();
        let b = CellKeyPair::generate();
        assert_ne!(
            attestation_report_data(a.public_key()),
            attestation_report_data(b.public_key())
        );
        assert_eq!(
            decode_public_key_b64(&a.public_key_b64()).unwrap(),
            *a.public_key()
        );
    }
}
