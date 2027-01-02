use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use aes::Aes256;
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_NO_WRAP;
use cbc::{Decryptor, Encryptor};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use native_tls::{HandshakeError, Identity, MidHandshakeTlsStream, Protocol, TlsConnector, TlsStream};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumContext};
use openssl::hash::{Hasher, MessageDigest};
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::kick::kick_terminal_json;

type Aes256CbcDec = Decryptor<Aes256>;
type Aes256CbcEnc = Encryptor<Aes256>;

/// Un-inverted `.rodata` AES-256 key (`aes_key_data`) used by `elock_alps_util_io_init`
/// for `PQ.key` (separate from `!KIKI_AES_KEY_RODATA` used by `identity.rs` for `kiki.dat`).
pub const PQ_AES_KEY_RODATA: [u8; 32] = [
    0x7c, 0x6f, 0x4b, 0xf1, 0xf7, 0x4a, 0x10, 0x5a, 0x8d, 0xc0, 0xd6, 0xb1, 0xa2, 0x97, 0xfc,
    0xdb, 0x02, 0x72, 0xb9, 0xa7, 0xcb, 0x64, 0x8c, 0x6f, 0x1b, 0xb3, 0xa5, 0xde, 0x60, 0x58,
    0x9c, 0x37,
];


/// Native `elock_alps_util_initialize` / `P2PAPL_SSLInitialize` copy the 16-byte device id
/// (`ownKikiId` / `strKikiID`) into `aes_iv_data`, and `elock_alps_util_io_init` uses it as the
/// AES-CBC IV for both `PQ.key` blocks. It is *not* zero and it is *not* the `kiki.dat` AES key.
pub const KIKI_ID_LEN: usize = 16;
pub const PQ_KEY_LEN: usize = 256;
pub const PQ_BLOCK_LEN: usize = 0x80;


/// Copies the first 16 bytes of a raw kiki/viana id buffer.
///
/// This is for callers that already have the binary 16-byte id. It is **not** for the decoded
/// `kiki.dat` plaintext, which is `USER_HEX:PW_HEX`; pass the client's `unique_id` string to
/// [`kiki_id_from_viana_id`] instead.
pub fn kiki_id_from_bytes(bytes: &[u8]) -> Result<[u8; KIKI_ID_LEN]> {
    if bytes.len() < KIKI_ID_LEN {
        return Err(anyhow!(
            "decoded kiki id is {} bytes, expected at least {}",
            bytes.len(),
            KIKI_ID_LEN
        ));
    }
    let mut id = [0u8; KIKI_ID_LEN];
    id.copy_from_slice(&bytes[..KIKI_ID_LEN]);
    Ok(id)
}

/// Copies a viana/kiki id string into the 16-byte AES IV buffer, zero-padding short ids.
///
/// The native `P2PAPL_SSLInitialize` copies `strKikiID` into `aes_iv_data` with a 16-byte
/// `memcpy`; for the 16-character ids used by the app this is the identity. This helper is
/// what [`ElockSecureSession::new`] uses when only the viana id string is available.
pub fn kiki_id_from_viana_id(viana_id: &str) -> [u8; KIKI_ID_LEN] {
    let mut id = [0u8; KIKI_ID_LEN];
    let n = viana_id.len().min(KIKI_ID_LEN);
    id[..n].copy_from_slice(&viana_id.as_bytes()[..n]);
    id
}

/// `s_init` / `FnDefCipher_SetClCert` serializes DER certificates into a `uint24`-length-prefixed
/// list bounded to `0x13f4` bytes.
pub const MAX_WIRE_CERT_CHAIN_BYTES: usize = 0x13f4;

/// `FnHSParseSslHeader` rejects TLS record payloads `>= 0x1401` (`> 0x1400`).
pub const MAX_TLS_RECORD_PAYLOAD_BYTES: usize = 0x1400;

/// `FnHSParseFinishedData` expects 12-byte (TLS 1.2) or 36-byte (SSL 3.0) `verify_data`.
pub const FINISHED_VERIFY_DATA_TLS12_LEN: usize = 0x0c;
pub const FINISHED_VERIFY_DATA_SSL30_LEN: usize = 0x24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureState {
    Init,
    Connecting,
    Connected,
}

/// Inner JSON: DPGetElockStateDemandRequest
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetElockStateRequest {
    pub request: &'static str,
    pub attr: serde_json::Value,
    pub seq_no: i16,
    pub in_house: bool,
}

/// Inner JSON: DPSecureElockControlDemandRequest + SecureControlInfo
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockControlInfo {
    pub device_no: i32,
    pub function: i32, // 0 or 1
    pub param_num: i32,
    pub param_array: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockControlAttr {
    pub control_info: ElockControlInfo,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockControlRequest {
    pub request: &'static str,
    pub attr: ElockControlAttr,
    pub seq_no: i16,
    pub in_house: bool,
}

/// Inner JSON: DPGetElockStateDemandResponse
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockStateItem {
    #[serde(rename = "OnOffState")]
    pub on_off_state: i32,
    pub lock_alarm_state: bool,
    pub lock_alarm_seq_no: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockState {
    pub elock_num: i32,
    pub elock_state_array: Vec<ElockStateItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetElockStateResponse {
    pub response: String,
    pub seq_no: i16,
    pub result: bool,
    pub attr: GetElockStateResponseAttr,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetElockStateResponseAttr {
    pub elock_state: ElockState,
}

/// Inner JSON: DPElockControlDemandRespone
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockControlResponse {
    pub response: String,
    pub seq_no: i16,
    pub result: bool,
    pub reason: i32, // 0 = success, 1 = locking / not permitted, 2 = pw not set, 3 = pw mismatch
}

#[derive(Debug)]
pub enum DecryptedElockMessage {
    ElockState(GetElockStateResponse),
    ElockControl(ElockControlResponse),
    Unknown(serde_json::Value),
}

/// Descriptor matching `s_sort_certificate` / `FnDefCipher_SetClCert` entries (DER bytes, not PEM).
#[derive(Debug, Clone)]
pub struct DerCertEntry {
    pub der: Vec<u8>,
}

/// Reconstructed `0x69c`-byte internal CRT key context (`s_create_crtkey` / `FnDefCipher_SetClPrvKey`).
pub struct NativeCrtKeyContext {
    pub key_len: u16,     // +0x68e (0x80..=0x100, modulus bytes)
    pub modulus_len: u16, // +0x688
    pub p_len: u16,       // +0x68a
    pub q_len: u16,       // +0x68c
    pub exp_len: u16,     // +0x690 (e = 65537 -> 3 bytes)
    pub dp_len: u16,      // +0x692
    pub dq_len: u16,      // +0x694
    pub qinv_len: u16,    // +0x696
    pub rsa: Rsa<openssl::pkey::Private>,
}

/// PRF key-block selectors matching `FnCreateCryptKey` (`*param_5 >> 0x1a & 3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativePrfVariant {
    Prf30Sha1Md5,
    Prf33HmacSha256,
    PrfLegacyMd5Sha1Xor,
}

impl NativePrfVariant {
    pub fn from_suite_word(suite_word: u32) -> Self {
        match (suite_word >> 26) & 3 {
            3 => Self::Prf33HmacSha256,
            0 => Self::Prf30Sha1Md5,
            _ => Self::PrfLegacyMd5Sha1Xor,
        }
    }
}

/// In-memory BIO backing the `openssl` TLS stream over `ENCsequence` / `ENCdata` kick frames.
#[derive(Default)]
struct MemoryBio {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
    read_calls: usize,
    read_bytes: usize,
    would_block_reads: usize,
    write_calls: usize,
    write_bytes: usize,
}

impl MemoryBio {
    fn reset_io_stats(&mut self) {
        self.read_calls = 0;
        self.read_bytes = 0;
        self.would_block_reads = 0;
        self.write_calls = 0;
        self.write_bytes = 0;
    }
}

impl Read for MemoryBio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls += 1;
        if self.inbound.is_empty() {
            self.would_block_reads += 1;
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "awaiting inbound TLS bytes",
            ));
        }
        let n = self.inbound.len().min(buf.len());
        for (dst, src) in buf[..n].iter_mut().zip(self.inbound.drain(..n)) {
            *dst = src;
        }
        self.read_bytes += n;
        Ok(n)
    }
}

impl Write for MemoryBio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        self.write_bytes += buf.len();
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum TlsState {
    Init,
    Handshaking(MidHandshakeTlsStream<MemoryBio>),
    Connected(TlsStream<MemoryBio>),
}

/// Encapsulates the TLS session and outbound `ENCdata` queue (1 in-flight at a time,
/// matching `DoorSecureController.sendSSLData` / `onReadSuccess`).
pub struct ElockSecureSession {
    state: SecureState,
    base_viana_id: String,
    connector: TlsConnector,
    tls: TlsState,
    send_queue: VecDeque<String>,
    in_flight: bool,
    in_house: bool,
    next_seq_no: i16,
    wire_cert_chain: Vec<u8>,
    crt_key: NativeCrtKeyContext,
    /// Expected peer certificate pin: `SHA-256(modulus || signature)`, matching
    /// `FnCheckCert` / `s_make_index_homenw` in `libisys.so`. `None` skips the check.
    peer_pin: Option<[u8; 32]>,
    /// Base64 certificate pin returned by local CGI `108` (`RegisterResponse::cert`),
    /// logged non-fatally when the base sends its `Certificate` in `ENCsequence`.
    expected_base_cert_b64: Option<String>,
}

impl ElockSecureSession {
    /// Builds a session from the device's provisioned material.
    ///
    /// * `client_cert_path` is the provisioned `alps.pem` client certificate.
    /// * `pq_key_path` is the provisioned 256-byte `PQ.key`.
    /// * `local_viana_id` is used as both the certificate serial and the `PQ.key` AES IV,
    ///   matching the single `strKikiID` passed to `P2PAPL_SSLInitialize`.
    /// * `peer_pin` is the expected peer certificate pin
    ///   (`SHA-256(modulus || signature)`, the `keyHashVal` checked by `FnCheckCert`).
    ///   Pass `None` to skip the peer pin check.
    ///
    /// If `PQ.key` / `alps.pem` do not exist yet, call [`provision_pq_key`] first and pass the
    /// returned pin to the peer out-of-band (the native `P2PAPLSSLInitialize` does the same).
    pub fn new(
        base_viana_id: &str,
        local_viana_id: &str,
        client_cert_path: &Path,
        pq_key_path: &Path,
        peer_pin: Option<[u8; 32]>,   // <-- None skips the check
        in_house: bool,
    ) -> Result<Self>{
        let kiki_id = kiki_id_from_viana_id(local_viana_id);
        let crt_key = load_pq_key(&kiki_id, pq_key_path)
            .with_context(|| format!("loading PQ.key from {}", pq_key_path.display()))?;

        let client_cert_pem = fs::read(client_cert_path).with_context(|| {
            format!(
                "reading client certificate from {}",
                client_cert_path.display()
            )
        })?;
        let client_cert = X509::from_pem(&client_cert_pem).with_context(|| {
            format!(
                "parsing client certificate PEM from {}",
                client_cert_path.display()
            )
        })?;

        // `alps.pem` must be the certificate for the private key in `PQ.key`.
        let cert_modulus = client_cert
            .public_key()
            .context("reading alps.pem public key")?
            .rsa()
            .context("alps.pem public key is not RSA")?
            .n()
            .to_vec();
        let key_modulus = crt_key.rsa.n().to_vec();
        if cert_modulus != key_modulus {
            return Err(anyhow!(
                "alps.pem public key does not match PQ.key (cert {} bytes, key {} bytes)",
                cert_modulus.len(),
                key_modulus.len()
            ));
        }

        // `FnDefCipher_SetClCert` + `FnDefCipher_SetClPrvKey`: the provisioned `alps.pem`
        // certificate is paired with the private key reconstructed from `PQ.key`.
        let rsa_copy = Rsa::private_key_from_der(&crt_key.rsa.private_key_to_der()?)?;
        let pkey = PKey::from_rsa(rsa_copy)?;
        let key_pem = pkey.private_key_to_pem_pkcs8()?;
        let ident = Identity::from_pkcs8(&client_cert_pem, &key_pem)
            .context("building native-tls identity from alps.pem + PQ.key")?;

        let der_entries = pem_bundle_to_der_entries(&client_cert_pem)?;
        let wire_cert_chain = serialize_cert_chain_uint24(&der_entries, MAX_WIRE_CERT_CHAIN_BYTES);

        let mut builder = TlsConnector::builder();
        builder
            // The native `s_init` stack is TLS 1.2; do not let native-tls negotiate TLS 1.3.
            .max_protocol_version(Some(Protocol::Tlsv12))
            // The native layer authenticates the peer with `FnCheckCert`, a pinned
            // SHA-256 over the peer certificate modulus + signature, not with a CA chain.
            // `native_tls` has no verify callback, so the pin is enforced immediately
            // after the handshake and before any application data is written.
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .identity(ident);

        let connector = builder
            .build()
            .context("building native-tls TlsConnector for elock")?;

        info!(
            local_viana_id,
            pqkey_bytes = PQ_KEY_LEN,
            crt_key_len = crt_key.key_len,
            client_cert_der_len = client_cert.to_der()?.len(),
            "elock initialized PQ.key and client identity"
        );

        Ok(Self {
            state: SecureState::Init,
            base_viana_id: base_viana_id.to_owned(),
            connector,
            tls: TlsState::Init,
            send_queue: VecDeque::new(),
            in_flight: false,
            in_house,
            next_seq_no: 1,
            wire_cert_chain,
            crt_key,
            peer_pin,
            expected_base_cert_b64: None,
        })
    }

    /// Attaches the base64 `cert` string returned by local CGI `108` for non-fatal
    /// comparison against the base's TLS `Certificate` in `ENCsequence`.
    pub fn with_expected_base_cert(mut self, cert_b64: Option<String>) -> Self {
        self.expected_base_cert_b64 = cert_b64;
        self
    }

    pub fn wire_cert_chain(&self) -> &[u8] {
        &self.wire_cert_chain
    }

    /// Compatibility wrapper that uses `local_viana_id` for both the certificate serial and the
    /// `PQ.key` AES IV. Pass the client's 16-character kiki/viana id here.
    pub fn from_decoded_kiki(
        base_viana_id: &str,
        local_viana_id: &str,
        client_cert_path: &Path,
        pq_key_path: &Path,
        peer_pin: [u8; 32],
        in_house: bool,
    ) -> Result<Self> {
        Self::new(
            base_viana_id,
            local_viana_id,
            client_cert_path,
            pq_key_path,
            Some(peer_pin),
            in_house,
        )
    }

    pub fn crt_key(&self) -> &NativeCrtKeyContext {
        &self.crt_key
    }

    /// Mirrors `FnCheckCert`: recompute `SHA-256(modulus || signature)` from the peer's
    /// certificate and compare it with the provisioned `keyHashVal`.
    fn verify_peer_pin(&self, stream: &TlsStream<MemoryBio>) -> Result<()> {
        let Some(expected) = self.peer_pin else {
            info!("elock peer certificate pin verification skipped");
            return Ok(());
        };

        let peer = stream
            .peer_certificate()?
            .ok_or_else(|| anyhow!("peer did not present a certificate"))?;
        let der = peer.to_der()?;
        let actual = compute_cert_pin(&der)?;
        if !openssl::memcmp::eq(&actual, &expected) {
            return Err(anyhow!(
                "peer certificate pin mismatch (expected {}, got {})",
                hex_lower(&expected),
                hex_lower(&actual)
            ));
        }
        info!("elock peer certificate pin verified");
        Ok(())
    }

    fn alloc_seq(&mut self) -> i16 {
        let s = self.next_seq_no;
        self.next_seq_no = if s >= i16::MAX || s < 1 { 1 } else { s + 1 };
        s
    }

    async fn send_kick_json(
        &self,
        sender_tx: &mpsc::Sender<String>,
        payload: serde_json::Value,
    ) -> Result<()> {
        let xml = kick_terminal_json(&self.base_viana_id, payload);
        debug!(bytes = xml.len(), xml = %xml, "elock sending kick XML");
        sender_tx
            .send(xml)
            .await
            .map_err(|e| anyhow!("send elock kick: {e}"))
    }

    pub async fn start_handshake(&mut self, sender_tx: &mpsc::Sender<String>) -> Result<()> {
        info!(base_viana_id = %self.base_viana_id, "elock starting TLS handshake");
        self.tls = TlsState::Init;
        self.state = SecureState::Connecting;
        self.in_flight = false;

        let bio = MemoryBio::default();
        match self.connector.connect(&self.base_viana_id, bio) {
            Ok(stream) => {
                let b = stream.get_ref();
                info!(
                    read_calls = b.read_calls,
                    read_bytes = b.read_bytes,
                    would_block_reads = b.would_block_reads,
                    write_calls = b.write_calls,
                    write_bytes = b.write_bytes,
                    outbound_records = %summarize_tls_records(&b.outbound),
                    "elock TLS connect() returned Connected"
                );
                self.tls = TlsState::Connected(stream);
            }
            Err(HandshakeError::WouldBlock(mid)) => {
                let b = mid.get_ref();
                info!(
                    inbound_remaining = b.inbound.len(),
                    outbound_pending = b.outbound.len(),
                    read_calls = b.read_calls,
                    read_bytes = b.read_bytes,
                    would_block_reads = b.would_block_reads,
                    write_calls = b.write_calls,
                    write_bytes = b.write_bytes,
                    outbound_records = %summarize_tls_records(&b.outbound),
                    "elock TLS connect() returned WouldBlock (awaiting server flight)"
                );
                self.tls = TlsState::Handshaking(mid);
            }
            Err(HandshakeError::Failure(e)) => {
                warn!(error = %e, "elock TLS connect() failed");
                self.state = SecureState::Init;
                return Err(e.into());
            }
        }
        self.pump_handshake(sender_tx).await
    }

    pub async fn request_elock_state(&mut self, sender_tx: &mpsc::Sender<String>) -> Result<()> {
        let seq = self.alloc_seq();
        let inner = serde_json::to_string(&GetElockStateRequest {
            request: "getElockState",
            attr: serde_json::json!({}),
            seq_no: seq,
            in_house: self.in_house,
        })?;
        self.send_queue.push_back(inner);
        info!(
            seq,
            state = ?self.state,
            queue_len = self.send_queue.len(),
            "elock queued getElockState"
        );
        self.kick_outbound(sender_tx).await
    }

    pub async fn request_elock_control(
        &mut self,
        device_no: i32,
        function: i32,
        password: &str,
        sender_tx: &mpsc::Sender<String>,
    ) -> Result<()> {
        let seq = self.alloc_seq();
        let inner = serde_json::to_string(&ElockControlRequest {
            request: "elockControl",
            attr: ElockControlAttr {
                control_info: ElockControlInfo {
                    device_no,
                    function,
                    param_num: 1,
                    param_array: vec![password.to_owned()],
                },
            },
            seq_no: seq,
            in_house: self.in_house,
        })?;
        self.send_queue.push_back(inner);
        info!(
            seq,
            state = ?self.state,
            queue_len = self.send_queue.len(),
            "elock queued elockControl"
        );
        self.kick_outbound(sender_tx).await
    }

    async fn kick_outbound(&mut self, sender_tx: &mpsc::Sender<String>) -> Result<()> {
        match self.state {
            SecureState::Init => self.start_handshake(sender_tx).await,
            SecureState::Connecting => Ok(()),
            SecureState::Connected => self.flush_next_enc_data(sender_tx).await,
        }
    }

    pub async fn handle_inbound_json(
        &mut self,
        v: &serde_json::Value,
        sender_tx: &mpsc::Sender<String>,
    ) -> Result<Option<DecryptedElockMessage>> {

        if let Some(result) = v.get("result").and_then(|x| x.as_bool()) {
            if !result {
                let cmd = v
                    .get("response")
                    .or_else(|| v.get("request"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let seq_no = v
                    .get("seqNo")
                    .and_then(|x| x.as_i64())
                    .and_then(|n| i16::try_from(n).ok());
                let res_info = v.pointer("/attr/resInfo").and_then(|x| x.as_u64());
                warn!(cmd, ?seq_no, ?res_info, payload = %v, "elock inbound JSON result=false");
                if cmd == "ENCsequence" {
                    self.close().await;
                } else if cmd == "ENCdata" {
                    self.in_flight = false;
                }
                return Ok(None);
            }
        }

        let cmd = v
            .get("response")
            .or_else(|| v.get("request"))
            .and_then(|x| x.as_str())
            .unwrap_or("");

        match cmd {
            "getState" | "notifyState" => {
                let ssl_reset = v
                    .pointer("/attr/sslReset")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);
                let req_state = v
                    .pointer("/attr/reqState")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);

                if ssl_reset {
                    self.close().await;
                    return Ok(None);
                }
                if req_state {
                    self.request_elock_state(sender_tx).await?;
                }
                Ok(None)
            }
            "ENCsequence" => {
                let res_info = v
                    .pointer("/attr/resInfo")
                    .and_then(|x| x.as_i64())
                    .unwrap_or(0);
                if res_info != 0 {
                    warn!(res_info, "elock ENCsequence non-zero resInfo; closing TLS session");
                    self.close().await;
                    return Ok(None);
                }

                let b64 = v
                    .pointer("/attr/encriptedData")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if b64.is_empty() {
                    warn!("elock ENCsequence empty encriptedData; ignoring");
                    return Ok(None);
                }
                let bytes = BASE64_NO_WRAP
                    .decode(b64)
                    .context("ENCsequence base64 decode")?;
                validate_encripted_data_framing("ENCsequence", &bytes)?;
                log_inbound_peer_cert(&bytes, self.expected_base_cert_b64.as_deref());
                info!(in_bytes = bytes.len(), res_info, "elock received ENCsequence");

                let tls_state = std::mem::replace(&mut self.tls, TlsState::Init);
                match tls_state {
                    TlsState::Handshaking(mut mid) => {
                        mid.get_mut().inbound.extend(bytes);
                        let inbound_before = mid.get_ref().inbound.len();
                        let inbound_records = {
                            let slice = mid.get_mut().inbound.make_contiguous();
                            summarize_tls_records(slice)
                        };
                        mid.get_mut().reset_io_stats();
                        match mid.handshake() {
                            Ok(stream) => {
                                let b = stream.get_ref();
                                info!(
                                    inbound_before,
                                    inbound_remaining = b.inbound.len(),
                                    outbound_pending = b.outbound.len(),
                                    read_calls = b.read_calls,
                                    read_bytes = b.read_bytes,
                                    would_block_reads = b.would_block_reads,
                                    write_calls = b.write_calls,
                                    write_bytes = b.write_bytes,
                                    inbound_records = %inbound_records,
                                    outbound_records = %summarize_tls_records(&b.outbound),
                                    "elock TLS handshake() returned Connected"
                                );
                                self.tls = TlsState::Connected(stream);
                            }
                            Err(HandshakeError::WouldBlock(next_mid)) => {
                                let b = next_mid.get_ref();
                                let reason = if b.inbound.is_empty() && b.would_block_reads > 0 {
                                    "consumed all inbound bytes; awaiting next server TLS flight"
                                } else if b.would_block_reads > 0 {
                                    "hit WouldBlock with unconsumed inbound bytes"
                                } else {
                                    "WouldBlock without empty-inbound read"
                                };
                                info!(
                                    reason,
                                    inbound_before,
                                    inbound_remaining = b.inbound.len(),
                                    outbound_pending = b.outbound.len(),
                                    read_calls = b.read_calls,
                                    read_bytes = b.read_bytes,
                                    would_block_reads = b.would_block_reads,
                                    write_calls = b.write_calls,
                                    write_bytes = b.write_bytes,
                                    inbound_records = %inbound_records,
                                    outbound_records = %summarize_tls_records(&b.outbound),
                                    "elock TLS handshake() returned WouldBlock"
                                );
                                self.tls = TlsState::Handshaking(next_mid);
                            }
                            Err(HandshakeError::Failure(e)) => {
                                warn!(
                                    error = %e,
                                    inbound_before,
                                    inbound_records = %inbound_records,
                                    "elock TLS handshake() failed"
                                );
                                self.close().await;
                                return Err(e.into());
                            }
                        }
                    }
                    other => {
                        self.tls = other;
                        warn!("received ENCsequence while not handshaking");
                        return Ok(None);
                    }
                }

                self.pump_handshake(sender_tx).await?;
                Ok(None)
            }
            "ENCdata" => {
                if self.state != SecureState::Connected {
                    warn!("received ENCdata while not connected");
                    return Ok(None);
                }
                let b64 = v
                    .pointer("/attr/encriptedData")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if b64.is_empty() {
                    warn!("elock ENCdata empty encriptedData; ignoring");
                    return Ok(None);
                }
                let bytes = BASE64_NO_WRAP
                    .decode(b64)
                    .context("ENCdata base64 decode")?;
                validate_encripted_data_framing("ENCdata", &bytes)?;
                let in_bytes = bytes.len();

                let stream = match &mut self.tls {
                    TlsState::Connected(s) => s,
                    _ => return Err(anyhow!("missing connected TLS stream")),
                };
                stream.get_mut().inbound.extend(bytes);

                let mut plaintext = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => plaintext.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e.into()),
                    }
                }

                if plaintext.is_empty() {
                    return Ok(None);
                }

                let json_str = String::from_utf8(plaintext).context("ENCdata UTF-8")?;
                info!(in_bytes, json = %json_str, "elock ENCdata decrypted");
                let val: serde_json::Value = serde_json::from_str(&json_str)?;

                if self.in_flight && val.get("response").is_some() {
                    self.send_queue.pop_front();
                    self.in_flight = false;
                    self.flush_next_enc_data(sender_tx).await?;
                }

                let resp_cmd = val.get("response").and_then(|x| x.as_str()).unwrap_or("");
                let msg = match resp_cmd {
                    "getElockState" => {
                        DecryptedElockMessage::ElockState(serde_json::from_value(val)?)
                    }
                    "elockControl" => {
                        DecryptedElockMessage::ElockControl(serde_json::from_value(val)?)
                    }
                    _ => DecryptedElockMessage::Unknown(val),
                };
                Ok(Some(msg))
            }
            _ => Ok(None),
        }
    }

    async fn pump_handshake(&mut self, sender_tx: &mpsc::Sender<String>) -> Result<()> {
        let (out_bytes, is_connected) = match &mut self.tls {
            TlsState::Handshaking(mid) => (std::mem::take(&mut mid.get_mut().outbound), false),
            TlsState::Connected(stream) => (std::mem::take(&mut stream.get_mut().outbound), true),
            TlsState::Init => return Err(anyhow!("missing TLS state")),
        };

        if !out_bytes.is_empty() {
            if let Err(e) = validate_encripted_data_framing("ENCsequence-out", &out_bytes) {
                let preview_len = out_bytes.len().min(32);
                warn!(
                    out_len = out_bytes.len(),
                    head_hex = ?&out_bytes[..preview_len],
                    error = %e,
                    "elock ENCsequence-out framing check failed"
                );
                self.close().await;
                return Err(e);
            }
            let seq = self.alloc_seq();
            info!(seq, out_bytes = out_bytes.len(), "elock sending ENCsequence");
            let payload = serde_json::json!({
                "request": "ENCsequence",
                "attr": {
                    "reqInfo": 0,
                    "encriptedData": BASE64_NO_WRAP.encode(&out_bytes),
                },
                "seqNo": seq,
                "inHouse": self.in_house,
            });
            self.send_kick_json(sender_tx, payload).await?;
        }
        
        if is_connected && self.state == SecureState::Connecting {
            // `FnCheckCert` authenticates the peer during the native handshake. `native_tls`
            // cannot run a custom verify callback, so enforce the same pinned
            // `SHA-256(modulus || signature)` before any application data is written.
            let pin_result = match &self.tls {
                TlsState::Connected(stream) => self.verify_peer_pin(stream),
                _ => Err(anyhow!("missing connected TLS stream after handshake")),
            };
            if let Err(e) = pin_result {
                warn!(error = %e, "elock peer certificate pin verification failed");
                self.close().await;
                return Err(e);
            }
            info!("elock TLS handshake complete");
            self.state = SecureState::Connected;
            self.flush_next_enc_data(sender_tx).await?;
        }
        Ok(())
    }

    async fn flush_next_enc_data(&mut self, sender_tx: &mpsc::Sender<String>) -> Result<()> {
        if self.in_flight || self.state != SecureState::Connected {
            info!(
                in_flight = self.in_flight,
                state = ?self.state,
                queue_len = self.send_queue.len(),
                "elock flush_next_enc_data skipped"
            );
            return Ok(());
        }
        let Some(inner_json) = self.send_queue.front().cloned() else {
            info!("elock flush_next_enc_data: queue empty");
            return Ok(());
        };

        let stream = match &mut self.tls {
            TlsState::Connected(s) => s,
            _ => return Err(anyhow!("missing connected TLS stream")),
        };
        stream.write_all(inner_json.as_bytes())?;
        stream.flush()?;
        let out_bytes = std::mem::take(&mut stream.get_mut().outbound);
        if out_bytes.is_empty() {
            warn!("elock flush_next_enc_data produced 0 wire bytes; skipping send");
            return Ok(());
        }
        validate_encripted_data_framing("ENCdata-out", &out_bytes)?;

        self.in_flight = true;
        let seq = self.alloc_seq();
        info!(
            seq,
            out_bytes = out_bytes.len(),
            inner_json = %inner_json,
            "elock sending ENCdata"
        );
        let payload = serde_json::json!({
            "request": "ENCdata",
            "attr": {
                "encriptedData": BASE64_NO_WRAP.encode(&out_bytes),
            },
            "seqNo": seq,
            "inHouse": self.in_house,
        });
        self.send_kick_json(sender_tx, payload).await
    }

    pub async fn close(&mut self) {
        self.tls = TlsState::Init;
        self.state = SecureState::Init;
        self.in_flight = false;
        self.send_queue.clear();
    }
}

/// Formats a concise summary of TLS records in a wire buffer for diagnostics.
fn summarize_tls_records(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "none".to_owned();
    }
    let mut parts = Vec::new();
    let mut offset = 0usize;
    let mut seen_ccs = false;
    while offset + 5 <= bytes.len() {
        let ct = bytes[offset];
        let rec_len = u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]) as usize;
        let end = offset + 5 + rec_len;
        if end > bytes.len() {
            parts.push(format!("Truncated(ct={ct:#04x},need={rec_len},have={})", bytes.len() - offset - 5));
            break;
        }
        let desc = match ct {
            0x14 => {
                seen_ccs = true;
                format!("ChangeCipherSpec({rec_len}B)")
            }
            0x15 => {
                if !seen_ccs && rec_len >= 2 {
                    format!("Alert(lvl={},desc={})", bytes[offset + 5], bytes[offset + 6])
                } else {
                    format!("Alert(enc,{rec_len}B)")
                }
            }
            0x16 => {
                if seen_ccs {
                    format!("Handshake(Encrypted/Finished,{rec_len}B)")
                } else if rec_len >= 1 {
                    let ht = bytes[offset + 5];
                    let name = match ht {
                        1 => "ClientHello",
                        2 => "ServerHello",
                        11 => "Certificate",
                        12 => "ServerKeyExchange",
                        13 => "CertificateRequest",
                        14 => "ServerHelloDone",
                        15 => "CertificateVerify",
                        16 => "ClientKeyExchange",
                        20 => "Finished",
                        _ => "Other",
                    };
                    format!("Handshake({name},{rec_len}B)")
                } else {
                    format!("Handshake(empty,{rec_len}B)")
                }
            }
            0x17 => format!("AppData({rec_len}B)"),
            _ => format!("Unknown({ct:#04x},{rec_len}B)"),
        };
        parts.push(desc);
        offset = end;
    }
    if offset < bytes.len() {
        parts.push(format!("Trailing({}B)", bytes.len() - offset));
    }
    parts.join(", ")
}

/// Non-fatally extracts the first DER certificate from an inbound `ENCsequence`
/// TLS flight and logs its `compute_cert_pin` alongside the `108` response `cert`.
fn log_inbound_peer_cert(bytes: &[u8], expected_base_cert_b64: Option<&str>) {
    let mut offset = 0usize;
    while offset + 5 <= bytes.len() {
        let content_type = bytes[offset];
        let rec_len = u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]) as usize;
        let end = offset + 5 + rec_len;
        if end > bytes.len() {
            break;
        }
        if content_type == 0x14 {
            break;
        }
        if content_type == 0x16 {
            let body = &bytes[offset + 5..end];
            let mut pos = 0usize;
            while pos + 4 <= body.len() {
                let msg_type = body[pos];
                let msg_len = ((body[pos + 1] as usize) << 16)
                    | ((body[pos + 2] as usize) << 8)
                    | (body[pos + 3] as usize);
                let msg_end = pos + 4 + msg_len;
                if msg_end > body.len() {
                    break;
                }
                if msg_type == 0x0b {
                    let payload = &body[pos + 4..msg_end];
                    if payload.len() >= 6 {
                        let first_len = ((payload[3] as usize) << 16)
                            | ((payload[4] as usize) << 8)
                            | (payload[5] as usize);
                        if 6 + first_len <= payload.len() {
                            let cert_der = &payload[6..6 + first_len];
                            match compute_cert_pin(cert_der) {
                                Ok(pin) => {
                                    let pin_b64 = BASE64_NO_WRAP.encode(pin);
                                    let pin_hex = hex_lower(&pin);
                                    let matches_108 =
                                        expected_base_cert_b64.map(|exp| exp == pin_b64);
                                    info!(
                                        cert_der_len = cert_der.len(),
                                        pin_b64 = %pin_b64,
                                        pin_hex = %pin_hex,
                                        expected_108_cert = ?expected_base_cert_b64,
                                        matches_108 = ?matches_108,
                                        "elock base certificate check (non-fatal)"
                                    );
                                }
                                Err(e) => {
                                    warn!(error = %e, "elock base certificate pin compute failed");
                                }
                            }
                        }
                    }
                    return;
                }
                pos = msg_end;
            }
        }
        offset = end;
    }
}

/// Validates TLS record-layer framing rules derived from `FnHSParseSslHeader`
/// and `FnHSParseHandShake` before passing `encriptedData` into `MemoryBio`.
fn validate_encripted_data_framing(label: &str, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Err(anyhow!("{label}: empty encriptedData"));
    }
    if bytes.len() < 5 {
        return Err(anyhow!(
            "{label}: shorter than 5-byte TLS record header ({} bytes)",
            bytes.len()
        ));
    }

    let mut offset = 0usize;
    let mut record_count = 0usize;
    let mut after_change_cipher_spec = false;
    while offset < bytes.len() {
        if bytes.len() - offset < 5 {
            return Err(anyhow!(
                "{label}: truncated TLS record header at offset {offset} (rem={})",
                bytes.len() - offset
            ));
        }
        let content_type = bytes[offset];
        let major = bytes[offset + 1];
        let minor = bytes[offset + 2];
        let rec_len = u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]) as usize;

        if !(0x14..=0x17).contains(&content_type) {
            return Err(anyhow!(
                "{label}: invalid TLS content type {content_type:#04x} at record {record_count}"
            ));
        }
        if major != 0x03 || minor > 0x04 {
            return Err(anyhow!(
                "{label}: unexpected TLS record version {major:#x}.{minor:#x} at record {record_count}"
            ));
        }
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD_BYTES {
            return Err(anyhow!(
                "{label}: out-of-bounds TLS record length {rec_len:#x} (max {MAX_TLS_RECORD_PAYLOAD_BYTES:#x})"
            ));
        }
        let end = offset
            .checked_add(5 + rec_len)
            .ok_or_else(|| anyhow!("{label}: record offset overflow"))?;
        if end > bytes.len() {
            return Err(anyhow!(
                "{label}: TLS record exceeds buffer ({end} > {})",
                bytes.len()
            ));
        }

        if content_type == 0x14 {
            after_change_cipher_spec = true;
        } else if content_type == 0x16 && !after_change_cipher_spec {
            check_handshake_frame_quirks(label, &bytes[offset + 5..end])?;
        }
        offset = end;
        record_count += 1;
    }
    Ok(())
}

/// Mirrors `FnHSParseHandShake` header & `Certificate` framing checks.
fn check_handshake_frame_quirks(label: &str, body: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    let mut msg_count = 0usize;
    while pos < body.len() {
        if msg_count >= 0x100 {
            return Err(anyhow!("{label}: handshake message count exceeded 0x100"));
        }
        if body.len() - pos < 4 {
            return Err(anyhow!("{label}: truncated handshake header at {pos}"));
        }
        let msg_type = body[pos];
        let msg_len = ((body[pos + 1] as usize) << 16)
            | ((body[pos + 2] as usize) << 8)
            | (body[pos + 3] as usize);
        if msg_len >= 0x10000 {
            warn!(
                label,
                msg_type,
                msg_len,
                "native FnHSParseHandShake truncates hash/cursor length to u16 for >= 0x10000 frames"
            );
        }
        let end = pos
            .checked_add(4 + msg_len)
            .ok_or_else(|| anyhow!("{label}: handshake length overflow"))?;
        if end > body.len() {
            return Err(anyhow!(
                "{label}: handshake body exceeds record ({end} > {})",
                body.len()
            ));
        }

        let payload = &body[pos + 4..end];
        match msg_type {
            0x0b => validate_certificate_message_framing(label, payload)?,
            0x14 => validate_finished_payload_len(label, payload.len())?,
            _ => {}
        }

        pos = end;
        msg_count += 1;
    }
    Ok(())
}

/// Mirrors `FnClient_HSParseCertificateData` outer `u16` length & first-cert `uint24` checks.
fn validate_certificate_message_framing(label: &str, payload: &[u8]) -> Result<()> {
    if payload.len() < 9 || payload[0] != 0x00 {
        return Err(anyhow!("{label}: invalid Certificate framing header"));
    }
    let list_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    if list_len + 3 != payload.len() {
        return Err(anyhow!(
            "{label}: Certificate u16 list_len ({list_len}) + 3 != payload_len ({})",
            payload.len()
        ));
    }
    let first_len = ((payload[3] as usize) << 16)
        | ((payload[4] as usize) << 8)
        | (payload[5] as usize);
    if first_len + 3 > list_len {
        return Err(anyhow!(
            "{label}: first cert uint24 ({first_len}) exceeds Certificate list ({list_len})"
        ));
    }
    Ok(())
}

/// Mirrors `FnHSParseFinishedData` expected `verify_data` length gate.
fn validate_finished_payload_len(label: &str, len: usize) -> Result<()> {
    if len != FINISHED_VERIFY_DATA_TLS12_LEN && len != FINISHED_VERIFY_DATA_SSL30_LEN {
        return Err(anyhow!(
            "{label}: unexpected Finished verify_data length {len} (expected 12 or 36)"
        ));
    }
    Ok(())
}

/// Decrypts `PQ.key` in two independent `0x80`-byte AES-256-CBC blocks using the un-inverted
/// `.rodata` key (not `KIKI_AES_KEY`, which is `!KIKI_AES_KEY_RODATA`).
///
/// `aes_iv` is the 16-byte device id (`ownKikiId` / `strKikiID`). The native code uses the same
/// IV for both blocks and does not chain the second block from the first.
fn decrypt_pq_key_blocks(
    pq_encrypted: &[u8],
    aes_key: &[u8; 32],
    aes_iv: &[u8; 16],
) -> Result<[u8; PQ_KEY_LEN]> {
    if pq_encrypted.len() != PQ_KEY_LEN {
        return Err(anyhow!(
            "expected {}-byte PQ.key, got {} bytes",
            PQ_KEY_LEN,
            pq_encrypted.len()
        ));
    }

    let mut block0 = pq_encrypted[..PQ_BLOCK_LEN].to_vec();
    Aes256CbcDec::new(aes_key.into(), aes_iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut block0)
        .map_err(|e| anyhow!("PQ.key block 0 AES-256-CBC decrypt failed: {e}"))?;

    let mut block1 = pq_encrypted[PQ_BLOCK_LEN..PQ_KEY_LEN].to_vec();
    Aes256CbcDec::new(aes_key.into(), aes_iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut block1)
        .map_err(|e| anyhow!("PQ.key block 1 AES-256-CBC decrypt failed: {e}"))?;

    let mut out = [0u8; PQ_KEY_LEN];
    out[..PQ_BLOCK_LEN].copy_from_slice(&block0);
    out[PQ_BLOCK_LEN..].copy_from_slice(&block1);
    Ok(out)
}

/// Encrypts the two RSA primes with AES-256-CBC using the device id as the IV.
/// `p` and `q` must be little-endian; they are right-padded with zeros to `0x80` bytes.
/// This is the inverse of [`decrypt_pq_key_blocks`] and mirrors `P2PAPL_SSLInitialize`
/// (`s_aes_cbc_encrypt` on `key+0x100` and `key+0x180`, each `0x80` bytes).
fn encrypt_pq_key_blocks(
    p: &[u8],
    q: &[u8],
    aes_key: &[u8; 32],
    aes_iv: &[u8; 16],
) -> Result<[u8; PQ_KEY_LEN]> {
    if p.len() > PQ_BLOCK_LEN || q.len() > PQ_BLOCK_LEN {
        return Err(anyhow!(
            "PQ.key primes must be <= {} bytes (got p={}, q={})",
            PQ_BLOCK_LEN,
            p.len(),
            q.len()
        ));
    }

    let mut block0 = [0u8; PQ_BLOCK_LEN];
    let mut block1 = [0u8; PQ_BLOCK_LEN];
    block0[..p.len()].copy_from_slice(p);
    block1[..q.len()].copy_from_slice(q);

    Aes256CbcEnc::new(aes_key.into(), aes_iv.into())
        .encrypt_padded_mut::<NoPadding>(&mut block0, PQ_BLOCK_LEN)
        .map_err(|e| anyhow!("PQ.key block 0 AES-256-CBC encrypt failed: {e}"))?;
    Aes256CbcEnc::new(aes_key.into(), aes_iv.into())
        .encrypt_padded_mut::<NoPadding>(&mut block1, PQ_BLOCK_LEN)
        .map_err(|e| anyhow!("PQ.key block 1 AES-256-CBC encrypt failed: {e}"))?;

    let mut out = [0u8; PQ_KEY_LEN];
    out[..PQ_BLOCK_LEN].copy_from_slice(&block0);
    out[PQ_BLOCK_LEN..].copy_from_slice(&block1);
    Ok(out)
}

/// Rebuilds the native RSA CRT key from the decrypted `p`/`q` halves.
///
/// The native `s_create_crtkey` uses public exponent `e = 65537` (3-byte `0x010001` at
/// `key+0x300`, length `3` at `key+0x690`) and computes `n`, `d`, `dP`, `dQ`, `qInv`.
fn rsa_from_pq(p_bytes: &[u8], q_bytes: &[u8], e_value: u32) -> Result<Rsa<openssl::pkey::Private>> {
    let p_be: Vec<u8> = p_bytes.iter().rev().copied().collect();
    let q_be: Vec<u8> = q_bytes.iter().rev().copied().collect();
    let p = BigNum::from_slice(&p_be)?;
    let q = BigNum::from_slice(&q_be)?;
    let e = BigNum::from_u32(e_value)?;
    let mut ctx = BigNumContext::new()?;

    let mut n = BigNum::new()?;
    n.checked_mul(&p, &q, &mut ctx)?;

    let one = BigNum::from_u32(1)?;
    let mut p_minus_1 = BigNum::new()?;
    p_minus_1.checked_sub(&p, &one)?;
    let mut q_minus_1 = BigNum::new()?;
    q_minus_1.checked_sub(&q, &one)?;

    // d = e^-1 mod (p-1)(q-1). Using phi instead of lcm is valid for RSA.
    let mut phi = BigNum::new()?;
    phi.checked_mul(&p_minus_1, &q_minus_1, &mut ctx)?;
    let mut d = BigNum::new()?;
    d.mod_inverse(&e, &phi, &mut ctx)?;

    let mut dp = BigNum::new()?;
    dp.nnmod(&d, &p_minus_1, &mut ctx)?;
    let mut dq = BigNum::new()?;
    dq.nnmod(&d, &q_minus_1, &mut ctx)?;
    let mut qinv = BigNum::new()?;
    qinv.mod_inverse(&q, &p, &mut ctx)?;

    let rsa = Rsa::from_private_components(n, e, d, p, q, dp, dq, qinv)?;
    if !rsa.check_key()? {
        return Err(anyhow!("PQ.key-derived RSA key failed check_key()"));
    }
    Ok(rsa)
}

fn crt_context_from_rsa(
    key_len: u16,
    rsa: Rsa<openssl::pkey::Private>,
) -> Result<NativeCrtKeyContext> {
    let p = rsa.p().ok_or_else(|| anyhow!("missing RSA p"))?;
    let q = rsa.q().ok_or_else(|| anyhow!("missing RSA q"))?;
    let e = rsa.e();
    let dp = rsa.dmp1().ok_or_else(|| anyhow!("missing RSA dmp1"))?;
    let dq = rsa.dmq1().ok_or_else(|| anyhow!("missing RSA dmq1"))?;
    let qinv = rsa.iqmp().ok_or_else(|| anyhow!("missing RSA iqmp"))?;

    Ok(NativeCrtKeyContext {
        key_len,
        modulus_len: rsa.n().num_bytes() as u16,
        p_len: p.num_bytes() as u16,
        q_len: q.num_bytes() as u16,
        exp_len: e.num_bytes() as u16,
        dp_len: dp.num_bytes() as u16,
        dq_len: dq.num_bytes() as u16,
        qinv_len: qinv.num_bytes() as u16,
        rsa,
    })
}

/// Loads and decrypts the provisioned `PQ.key`, then rebuilds the RSA CRT key exactly as
/// `elock_alps_util_io_init` / `init_alps` do (`s_aes_setkey` + two `s_aes_cbc_decrypt` calls
/// with `aes_iv_data` as the IV, followed by `s_create_crtkey`).
pub fn load_pq_key(
    kiki_id: &[u8; KIKI_ID_LEN],
    pq_key_path: &Path,
) -> Result<NativeCrtKeyContext> {
    let pq_raw = fs::read(pq_key_path)
        .with_context(|| format!("reading PQ.key from {}", pq_key_path.display()))?;
    let decrypted = decrypt_pq_key_blocks(&pq_raw, &PQ_AES_KEY_RODATA, kiki_id)
        .with_context(|| format!("decrypting PQ.key from {}", pq_key_path.display()))?;

    let p = &decrypted[..PQ_BLOCK_LEN];
    let q = &decrypted[PQ_BLOCK_LEN..];
    let rsa = rsa_from_pq(p, q, 65537)?;
    crt_context_from_rsa(rsa.size() as u16, rsa)
}

/// Provisions a fresh `PQ.key` + `alps.pem` pair from the device id, mirroring
/// `P2PAPL_SSLInitialize` in `libisys.so`.
///
/// The generated RSA-2048 key is split into `p`/`q`, each encrypted independently with
/// AES-256-CBC (`aes_key_data`, IV = the 16-byte kiki id derived from `local_viana_id`)
/// and written as the 256-byte `PQ.key`.
/// A self-signed certificate for the same key is written to `client_cert_path`.
///
/// Returns the certificate pin (`SHA-256(modulus || signature)`) — the same value the native
/// `P2PAPLSSLInitialize` returns as `outHashVal_si`. The peer must be given this pin
/// out-of-band; it is what `FnCheckCert` compares against `keyHashVal`.
pub fn provision_pq_key(
    local_viana_id: &str,
    pq_key_path: &Path,
    client_cert_path: &Path,
) -> Result<[u8; 32]> {
    let kiki_id = kiki_id_from_viana_id(local_viana_id);
    let e = BigNum::from_u32(65537)?;
    let rsa = Rsa::generate_with_e(2048, &e).context("generating RSA-2048 key for PQ.key")?;
    if !rsa.check_key()? {
        return Err(anyhow!("generated RSA key failed check_key()"));
    }

    let p = rsa.p().ok_or_else(|| anyhow!("missing RSA p"))?;
    let q = rsa.q().ok_or_else(|| anyhow!("missing RSA q"))?;
    let mut p_bytes = p.to_vec_padded(PQ_BLOCK_LEN as i32)?;
    p_bytes.reverse();
    let mut q_bytes = q.to_vec_padded(PQ_BLOCK_LEN as i32)?;
    q_bytes.reverse();

    let pq = encrypt_pq_key_blocks(&p_bytes, &q_bytes, &PQ_AES_KEY_RODATA, &kiki_id)?;
    fs::write(pq_key_path, &pq)
        .with_context(|| format!("writing PQ.key to {}", pq_key_path.display()))?;

    let cert = build_self_signed_cert(local_viana_id, &rsa)?;
    let cert_pem = cert.to_pem()?;
    fs::write(client_cert_path, &cert_pem).with_context(|| {
        format!(
            "writing client certificate to {}",
            client_cert_path.display()
        )
    })?;

    let pin = compute_cert_pin(&cert.to_der()?)?;
    info!(
        local_viana_id = ?local_viana_id,
        pqkey = %pq_key_path.display(),
        cert = %client_cert_path.display(),
        pin = %hex_lower(&pin),
        "provisioned PQ.key and alps.pem"
    );
    Ok(pin)
}

/// Ensures `PQ.key` + `alps.pem` exist, provisioning them if either file is missing.
///
/// If both files already exist, the pin is recomputed from the existing certificate (the native
/// code does not persist `keyHashVal`; it recomputes it from the certificate).
pub fn ensure_provisioned(
    local_viana_id: &str,
    pq_key_path: &Path,
    client_cert_path: &Path,
) -> Result<[u8; 32]> {
    let kiki_id = kiki_id_from_viana_id(local_viana_id);
    if pq_key_path.exists() && client_cert_path.exists() {
        // Validate that the existing PQ.key decrypts with this device id and matches the cert.
        let key = load_pq_key(&kiki_id, pq_key_path)?;
        let cert_pem = fs::read(client_cert_path).with_context(|| {
            format!(
                "reading existing client certificate from {}",
                client_cert_path.display()
            )
        })?;
        let cert = X509::from_pem(&cert_pem).with_context(|| {
            format!(
                "parsing existing client certificate PEM from {}",
                client_cert_path.display()
            )
        })?;
        let cert_modulus = cert
            .public_key()
            .context("reading existing alps.pem public key")?
            .rsa()
            .context("existing alps.pem public key is not RSA")?
            .n()
            .to_vec();
        if cert_modulus != key.rsa.n().to_vec() {
            return Err(anyhow!(
                "existing alps.pem does not match PQ.key; re-provision the pair"
            ));
        }
        return compute_cert_pin(&cert.to_der()?);
    }

    provision_pq_key(local_viana_id, pq_key_path, client_cert_path)
}

/// Computes the native certificate pin: `SHA-256(reversed(modulus) || exponent)`.
///
/// This matches `s_make_index_homenw` (`libisys.so`), which `FnCheckCert` compares with
/// `g_strHashVal`. `s_decode_certificate` extracts the two RSA public-key integers from the
/// certificate's `SubjectPublicKeyInfo`: the **modulus** (hashed with its bytes reversed into
/// the native little-endian big-number representation) and the **public exponent** (kept
/// big-endian, e.g. `01 00 01`). Both are stripped of the DER sign `0x00` byte and hashed with
/// no length prefix or separator.
pub fn compute_cert_pin(cert_der: &[u8]) -> Result<[u8; 32]> {
    let cert = X509::from_der(cert_der).context("parsing DER certificate for pin")?;
    let pubkey = cert.public_key().context("reading certificate public key")?;
    let rsa = pubkey.rsa().context("certificate public key is not RSA")?;
    // `s_decode_certificate` stores the RSA modulus as a big-number in little-endian byte order,
    // so the bytes are reversed before hashing. The exponent is kept in big-endian order
    // (e.g. `01 00 01` for 65537), each stripped of the DER sign `0x00` byte.
    let mut modulus = rsa.n().to_vec(); // minimal big-endian magnitude
    modulus.reverse(); // little-endian, as the native code stores it
    let exponent = rsa.e().to_vec();

    let mut hasher = Hasher::new(MessageDigest::sha256())?;
    hasher.update(&modulus)?;
    hasher.update(&exponent)?;
    let digest = hasher.finish()?;

    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn build_self_signed_cert(
    local_viana_id: &str,
    rsa: &Rsa<openssl::pkey::Private>,
) -> Result<X509> {
    let rsa_copy = Rsa::private_key_from_der(&rsa.private_key_to_der()?)?;
    let pkey = PKey::from_rsa(rsa_copy)?;

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;

    // The native certificate uses the 16-byte device/viana id as the serial,
    // not the binary kiki id that decrypts PQ.key.
    let mut serial_bytes = [0u8; KIKI_ID_LEN];
    let n = local_viana_id.len().min(KIKI_ID_LEN);
    serial_bytes[..n].copy_from_slice(&local_viana_id.as_bytes()[..n]);
    let serial_bn = BigNum::from_slice(&serial_bytes)?;
    let serial = serial_bn.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;

    // Native cert has empty issuer and subject.
    let name = X509NameBuilder::new()?.build();
    builder.set_issuer_name(&name)?;
    builder.set_subject_name(&name)?;

    let not_before = Asn1Time::from_str("140401000000Z")?;
    let not_after  = Asn1Time::from_str("491231000000Z")?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    builder.set_pubkey(&pkey)?;
    builder.sign(&pkey, MessageDigest::sha256())?;
    Ok(builder.build())
}

/// Serializes DER certificates matching `FnDefCipher_SetClCert` (`uint24` length prefix + DER),
/// bounded to both `MAX_WIRE_CERT_CHAIN_BYTES` (`0x13f4`) and the `u16` outer list check in
/// `FnClient_HSParseCertificateData`.
fn serialize_cert_chain_uint24(entries: &[DerCertEntry], max_bytes: usize) -> Vec<u8> {
    let effective_max = max_bytes.min(u16::MAX as usize);
    let mut out = Vec::new();
    for entry in entries {
        if entry.der.is_empty() {
            break;
        }
        let len = entry.der.len();
        if out.len() + len + 3 > effective_max {
            break;
        }
        out.push(0x00);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.extend_from_slice(&entry.der);
    }
    out
}

fn pem_bundle_to_der_entries(pem: &[u8]) -> Result<Vec<DerCertEntry>> {
    let certs = openssl::x509::X509::stack_from_pem(pem)
        .context("parsing PEM certificate bundle into X509 stack")?;
    certs
        .into_iter()
        .map(|c| c.to_der().map(|der| DerCertEntry { der }))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("encoding X509 certs to DER")
}