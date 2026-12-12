//! VIANA self-ID derivation, mirroring `tools/decode_kiki_dat.py`.
//!
//! On-disk `kiki.dat` is the bytewise-NOT of the printable Base64 wire form
//! of an AES-256-CBC ciphertext. The first 0x119 (281) bytes of plaintext are
//! the printable ASCII string `<USER_HEX>:<PW_HEX>` (24 + 1 + 256 chars), and
//! Base64-encoding that string produces the `signatureDeviceId` that the ELB
//! and Broadcast auth handshakes use verbatim as the HTTP Basic-Auth value.
//!
//! AES key + IV: rodata at offset `0x53d5d0` of `libp2papl_api.so` is the
//! bytewise-NOT'd form of the actual key; the live VIANA_COM_DecryptMsg path
//! NOT's it back. The IV is `0x55 * 16` (a.k.a. `NOT(0xaa * 16)`). Same
//! key+IV used for the mint-side `userAgent` encrypt — see [`crate::mint`].
//!
//! Verified against the official app's `VIANA_COM_DecryptMsg` path.


use aes::Aes256;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use cbc::{Encryptor};
use cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use std::error::Error as StdError;

type ExampleResult<T> = std::result::Result<T, Box<dyn StdError>>;

/// Bytewise-NOT'd form of the AES-256 key as it appears in
/// `libp2papl_api.so` rodata at file offset `0x53d5d0`.
pub const KIKI_AES_KEY_RODATA: [u8; 32] = [
    0x7c, 0x6f, 0x4b, 0xf1, 0xf7, 0x4a, 0x10, 0x5a, 0x8d, 0xc0, 0xd6, 0xb1, 0xa2, 0x97, 0xfc,
    0xdb, 0x02, 0x72, 0xb9, 0xa7, 0xcb, 0x64, 0x8c, 0x6f, 0x1b, 0xb3, 0xa5, 0xde, 0x60, 0x58,
    0x9c, 0x37,
];

/// The actual AES-256-CBC key: bitwise-NOT of the rodata constant.
pub const KIKI_AES_KEY: [u8; 32] = {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = !KIKI_AES_KEY_RODATA[i];
        i += 1;
    }
    out
};

/// AES-256-CBC IV: sixteen bytes of `0x55` (`NOT(0xaa * 16)`).
pub const KIKI_AES_IV: [u8; 16] = [0x55; 16];

/// Number of plaintext bytes Base64-encoded into `signatureDeviceId`.
pub const SELF_ID_RECORD_LEN: usize = 0x119;

type Aes256CbcEnc = Encryptor<Aes256>;

async fn encode_kiki() -> ExampleResult<()> {
    let mut plaintext = vec![0u8; 288];
    let mut auth = B64.decode("MDBkNjZkMDQwMDAyMDRhMTAwMzExZGI3OjJiYWQ0ZWRlMjZkZmY4Y2I1MDVlMDY1YmM5Y2UyYzQ1MmZlOGQ5NWY3NzlmOTdkNDQ0ZjQwNGVjNWY5NzM0ZjgzNTZmZTM5ODYwODAwMzY5Y2NmM2Q5MTBlOTFlMmIzODM4YzE1Y2Q1MzdiNGY3MTgzODJmMDI0OWRiYjdmZTFhMWY4ZDg1ODZiOTg2ZTU4ZmFkODRmZDVkZDgxZjUwMjQ2YzA2M2Y2OTNmM2QzMmM5NzdlMDc2MWJiMmU1NTJmMTVjY2Q5ODdkZDliYjJhOGE5M2JiNzcyMTAyMGUxOWM0ODI3YTA5OTkzYTBlZTZlY2JiZTcwYzhjNjc0ZGJlM2E=")?;

    if auth.len() != SELF_ID_RECORD_LEN {
        return Err(format!(
            "unexpected auth len: got {}, expected {}",
            auth.len(),
            SELF_ID_RECORD_LEN
        )
        .into());
    }
    auth[24] = b':';
    plaintext[..SELF_ID_RECORD_LEN].copy_from_slice(&auth);

    let ct = Encryptor::<Aes256>::new(&KIKI_AES_KEY.into(), &KIKI_AES_IV.into())
        .encrypt_padded_mut::<NoPadding>(&mut plaintext, 288)
        .map_err(|e| format!("encrypt failed: {e}"))?;

    let wire = B64.encode(ct);
    let on_disk: Vec<u8> = wire.bytes().map(|b| !b).collect();
    tokio::fs::write("/opt/viana-ha/identity/kiki.dat", &on_disk).await?;

    Ok(())
}

#[tokio::main]
async fn main() -> ExampleResult<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,viana_protocol=debug".parse().unwrap()),
        )
        .compact()
        .init();

    encode_kiki().await?;
    Ok(())
}