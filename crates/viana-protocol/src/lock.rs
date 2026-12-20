use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use aes::Aes256;
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_NO_WRAP;
use cbc::Decryptor;
use cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use native_tls::{Certificate, HandshakeError, Identity, MidHandshakeTlsStream, Protocol, TlsConnector, TlsStream};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumContext};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509Builder, X509NameBuilder};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::identity::{decode_kiki};
use crate::kick::kick_terminal_json;

type Aes256CbcDec = Decryptor<Aes256>;

/// Un-inverted `.rodata` AES-256 key (`aes_key_data`) used by `elock_alps_util_io_init`
/// for `PQ.key` (separate from `!KIKI_AES_KEY_RODATA` used by `identity.rs` for `kiki.dat`).
/// Populate with the exact 32-byte `.rodata` sequence from the `.so`.
pub const PQ_AES_KEY_RODATA: [u8; 32] = [0u8; 32];

/// Native `elock_alps_util_io_init` resets `local_a70` / `uStack_a68` from `_aes_iv_data`
/// and `_DUAL04_connect` before each `0x80`-byte `s_aes_cbc_decrypt` call.
/// Verify exact byte width in disassembly; placeholder zeros are used until extracted.
pub const PQ_IV_PREFIX_8: [u8; 8] = [0u8; 8];
pub const PQ_IV_SUFFIX_8: [u8; 8] = [0u8; 8];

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
    pub seq_no: i64,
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
    pub seq_no: i64,
    pub in_house: bool,
}

/// Inner JSON: DPGetElockStateDemandResponse
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElockStateItem {
    #[serde(rename = "OnOffState")]
    pub on_off_state: i32,
    pub lock_alarm_state: String,
    pub lock_alarm_seq_no: String,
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
    pub seq_no: i64,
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
    pub seq_no: i64,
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
#[derive(Debug, Clone)]
pub struct NativeCrtKeyContext {
    pub key_len: u16,     // +0x68e (0x80..=0x100)
    pub modulus_len: u16, // +0x688
    pub p_len: u16,       // +0x68a
    pub q_len: u16,       // +0x68c
    pub exp_len: u16,     // +0x690 (e = 3 in native s_create_crtkey)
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

/// In-memory BIO backing `native_tls` over `ENCsequence` / `ENCdata` kick frames.
#[derive(Default)]
struct MemoryBio {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
}

impl Read for MemoryBio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.inbound.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "awaiting inbound TLS bytes",
            ));
        }
        let n = self.inbound.len().min(buf.len());
        for (dst, src) in buf[..n].iter_mut().zip(self.inbound.drain(..n)) {
            *dst = src;
        }
        Ok(n)
    }
}

impl Write for MemoryBio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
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
    next_seq_no: i64,
    wire_cert_chain: Vec<u8>,
    crt_key: NativeCrtKeyContext,
}

impl ElockSecureSession {
    pub fn new(
        base_viana_id: &str,
        local_viana_id: &str,
        kiki_path: &Path,
        ca_cert_path: &Path,
        pqkey_path: &Path,
        in_house: bool,
    ) -> Result<Self> {
        let kiki_raw = fs::read(kiki_path)
            .with_context(|| format!("reading kiki.dat from {}", kiki_path.display()))?;
        let _decoded = decode_kiki(&kiki_raw)
            .with_context(|| format!("decoding kiki.dat from {}", kiki_path.display()))?;

        let ca_pem = fs::read(ca_cert_path)
            .with_context(|| format!("reading CA PEM from {}", ca_cert_path.display()))?;
        let ca_cert = Certificate::from_pem(&ca_pem)
            .with_context(|| format!("parsing CA PEM from {}", ca_cert_path.display()))?;

        let mut pq_iv = [0u8; 16];
        pq_iv[..8].copy_from_slice(&PQ_IV_PREFIX_8);
        pq_iv[8..].copy_from_slice(&PQ_IV_SUFFIX_8);

        let pq_raw = fs::read(pqkey_path)
            .with_context(|| format!("reading PQ.key from {}", pqkey_path.display()))?;
        let _pq_decrypted_blocks = decrypt_pq_key_blocks(&pq_raw, &PQ_AES_KEY_RODATA, &pq_iv)
            .with_context(|| format!("decrypting PQ.key from {}", pqkey_path.display()))?;

        let crt_key = create_native_crt_key(0x100)
            .context("generating native e=3 RSA CRT key context")?;

        let ident = build_fallback_tls_identity(local_viana_id, &crt_key)
            .context("building fallback native-tls identity")?;
        info!(
            local_viana_id,
            pqkey_bytes = pq_raw.len(),
            crt_key_len = crt_key.key_len,
            "elock initialized PQ.key decrypt and CRT key context"
        );

        let der_entries = pem_bundle_to_der_entries(&ca_pem)?;
        let wire_cert_chain = serialize_cert_chain_uint24(&der_entries, MAX_WIRE_CERT_CHAIN_BYTES);

        let mut builder = TlsConnector::builder();
        builder
            .add_root_certificate(ca_cert)
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .identity(ident);

        let connector = builder
            .build()
            .context("building native-tls TlsConnector for elock")?;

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
        })
    }

    pub fn wire_cert_chain(&self) -> &[u8] {
        &self.wire_cert_chain
    }

    pub fn crt_key(&self) -> &NativeCrtKeyContext {
        &self.crt_key
    }

    fn alloc_seq(&mut self) -> i64 {
        let s = self.next_seq_no;
        self.next_seq_no += 1;
        s
    }

    async fn send_kick_json(
        &self,
        sender_tx: &mpsc::Sender<String>,
        payload: serde_json::Value,
    ) -> Result<()> {
        let xml = kick_terminal_json(&self.base_viana_id, payload);
        info!(bytes = xml.len(), xml = %xml, "elock sending kick XML");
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
                self.tls = TlsState::Connected(stream);
            }
            Err(HandshakeError::WouldBlock(mid)) => {
                self.tls = TlsState::Handshaking(mid);
            }
            Err(HandshakeError::Failure(e)) => {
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
                warn!(cmd, "elock inbound JSON result=false");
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
                info!(in_bytes = bytes.len(), res_info, "elock received ENCsequence");

                let tls_state = std::mem::replace(&mut self.tls, TlsState::Init);
                match tls_state {
                    TlsState::Handshaking(mut mid) => {
                        mid.get_mut().inbound.extend(bytes);
                        match mid.handshake() {
                            Ok(stream) => {
                                info!("elock TLS handshake() returned Connected");
                                self.tls = TlsState::Connected(stream);
                            }
                            Err(HandshakeError::WouldBlock(next_mid)) => {
                                info!("elock TLS handshake() returned WouldBlock");
                                self.tls = TlsState::Handshaking(next_mid);
                            }
                            Err(HandshakeError::Failure(e)) => {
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

/// Decrypts `PQ.key` in two `0x80`-byte AES-256-CBC blocks using the un-inverted `.rodata` key
/// (not `KIKI_AES_KEY`, which is `!KIKI_AES_KEY_RODATA`).
fn decrypt_pq_key_blocks(
    pq_encrypted: &[u8],
    aes_key: &[u8; 32],
    aes_iv: &[u8; 16],
) -> Result<[u8; 256]> {
    if pq_encrypted.len() != 256 {
        return Err(anyhow!(
            "expected 256-byte PQ.key, got {} bytes",
            pq_encrypted.len()
        ));
    }

    let mut block0 = pq_encrypted[..0x80].to_vec();
    Aes256CbcDec::new(aes_key.into(), aes_iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut block0)
        .map_err(|e| anyhow!("PQ.key block 0 AES-256-CBC decrypt failed: {e}"))?;

    let mut block1 = pq_encrypted[0x80..0x100].to_vec();
    Aes256CbcDec::new(aes_key.into(), aes_iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut block1)
        .map_err(|e| anyhow!("PQ.key block 1 AES-256-CBC decrypt failed: {e}"))?;

    let mut out = [0u8; 256];
    out[..0x80].copy_from_slice(&block0);
    out[0x80..0x100].copy_from_slice(&block1);
    Ok(out)
}

/// Mirrors `s_create_crtkey`: generates an RSA CRT key pair with public exponent `e = 3`
/// and validates it with `check_key()`, rather than slicing `PQ.key` halves with `e = 65537`.
fn create_native_crt_key(key_len: u16) -> Result<NativeCrtKeyContext> {
    if !(0x80..=0x100).contains(&key_len) || (key_len > 0x80 && (key_len & 0x4f) != 0) {
        return Err(anyhow!("unsupported native CRT key_len: {key_len:#x}"));
    }

    let bits = (key_len as u32) * 8;
    let e = BigNum::from_u32(3)?;
    let rsa = Rsa::generate_with_e(bits, &e)
        .context("generating RSA key with native e=3")?;
    if !rsa.check_key()? {
        return Err(anyhow!("generated e=3 RSA key failed check_key()"));
    }

    let p = rsa.p().ok_or_else(|| anyhow!("missing RSA p"))?;
    let q = rsa.q().ok_or_else(|| anyhow!("missing RSA q"))?;
    let e_bn = rsa.e();
    let dp_src = rsa.dmp1().ok_or_else(|| anyhow!("missing RSA dmp1"))?;
    let dq_src = rsa.dmq1().ok_or_else(|| anyhow!("missing RSA dmq1"))?;
    let qinv_src = rsa.iqmp().ok_or_else(|| anyhow!("missing RSA iqmp"))?;

    let half = key_len / 2;
    let mut ctx = BigNumContext::new()?;
    let mut p_minus_1 = BigNum::new()?;
    let mut q_minus_1 = BigNum::new()?;
    let one = BigNum::from_u32(1)?;
    p_minus_1.checked_sub(p, &one)?;
    q_minus_1.checked_sub(q, &one)?;

    let mut dp = BigNum::new()?;
    let mut dq = BigNum::new()?;
    let mut qinv = BigNum::new()?;
    dp.nnmod(dp_src, &p_minus_1, &mut ctx)?;
    dq.nnmod(dq_src, &q_minus_1, &mut ctx)?;
    qinv.mod_inverse(qinv_src, p, &mut ctx)?;

    Ok(NativeCrtKeyContext {
        key_len,
        modulus_len: rsa.n().num_bytes() as u16,
        p_len: half,
        q_len: half,
        exp_len: e_bn.num_bytes() as u16,
        dp_len: dp.num_bytes() as u16,
        dq_len: dq.num_bytes() as u16,
        qinv_len: qinv.num_bytes() as u16,
        rsa,
    })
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

fn pem_bundle_to_der_entries(ca_pem: &[u8]) -> Result<Vec<DerCertEntry>> {
    let certs = openssl::x509::X509::stack_from_pem(ca_pem)
        .context("parsing PEM certificate bundle into X509 stack")?;
    certs
        .into_iter()
        .map(|c| c.to_der().map(|der| DerCertEntry { der }))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("encoding X509 certs to DER")
}

fn build_fallback_tls_identity(
    local_viana_id: &str,
    crt_key: &NativeCrtKeyContext,
) -> Result<Identity> {
    let rsa_copy = Rsa::private_key_from_der(&crt_key.rsa.private_key_to_der()?)?;
    let pkey = PKey::from_rsa(rsa_copy)?;

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;

    let serial_bn = BigNum::from_slice(local_viana_id.as_bytes())?;
    let serial = serial_bn.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;

    let empty_name = X509NameBuilder::new()?.build();
    builder.set_issuer_name(&empty_name)?;
    builder.set_subject_name(&empty_name)?;

    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(3650)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    builder.set_pubkey(&pkey)?;
    builder.sign(&pkey, MessageDigest::sha256())?;

    let cert_pem = builder.build().to_pem()?;
    let key_pem = pkey.private_key_to_pem_pkcs8()?;
    Identity::from_pkcs8(&cert_pem, &key_pem).context("loading fallback PKCS#8 identity")
}