//! Live VIANA mint test, Rust port of `tools/empirical_mint_test.py`.
//!
//! Sends one canonical mint request to `dipapp.bb-cygnus.jp`, decodes the
//! response into a usable identity bundle, and prints fingerprints. Allocates
//! one orphaned identity on Panasonic's VIANA side per run — harmless.
//!
//! Run with:
//!   `cargo run --example mint_live -p viana-protocol`
//!   `cargo run --example mint_live -p viana-protocol -- --random`
//!   `cargo run --example mint_live -p viana-protocol -- aa:bb:cc:dd:ee:ff`
//!   `cargo run --example mint_live -p viana-protocol -- 00000002199023255552`

use std::time::Duration;

use rand::Rng;
use viana_protocol::{
    identity::{from_wire_form, SELF_ID_RECORD_LEN},
    mint::{build_mint_request, send_request, DEFAULT_UNIQUE_ID},
};

fn mac_bytes_to_unique_id(bytes: [u8; 6]) -> (String, String) {
    let mac_str = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    );
    let mac_int: u64 = ((bytes[0] as u64) << 40)
        | ((bytes[1] as u64) << 32)
        | ((bytes[2] as u64) << 24)
        | ((bytes[3] as u64) << 16)
        | ((bytes[4] as u64) << 8)
        | (bytes[5] as u64);
    (mac_str, format!("{mac_int:020}"))
}

fn random_mac_unique_id() -> (String, String) {
    let mut bytes: [u8; 6] = rand::thread_rng().r#gen();
    // Locally administered, unicast MAC (same bit pattern as 02:00:00:00:00:00).
    bytes[0] = (bytes[0] & 0xFE) | 0x02;
    mac_bytes_to_unique_id(bytes)
}

fn parse_mac_to_unique_id(input: &str) -> Result<(String, String), String> {
    let hex_only: String = input.chars().filter(|c| *c != ':' && *c != '-').collect();
    if hex_only.len() == 12 && hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut bytes = [0u8; 6];
        for i in 0..6 {
            bytes[i] = u8::from_str_radix(&hex_only[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("invalid MAC byte: {e}"))?;
        }
        return Ok(mac_bytes_to_unique_id(bytes));
    }
    if let Ok(val) = input.parse::<u64>() {
        return Ok((format!("int:{val}"), format!("{val:020}")));
    }
    Err(format!(
        "unrecognized argument '{input}' (expected --random, a MAC like aa:bb:cc:dd:ee:ff, or a decimal integer)"
    ))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,viana_protocol=debug".parse().unwrap()),
        )
        .compact()
        .init();

    let unique_id = match std::env::args().nth(1).as_deref() {
        None => DEFAULT_UNIQUE_ID.to_string(),
        Some("--random" | "-r") => {
            let (mac, uid) = random_mac_unique_id();
            println!("Random MAC: {mac} -> unique_id: {uid}");
            uid
        }
        Some("-h" | "--help") => {
            println!("Usage: mint_live [--random | -r | <mac-address> | <decimal-id>]");
            return Ok(());
        }
        Some(arg) => {
            let (label, uid) = parse_mac_to_unique_id(arg)?;
            println!("Input {label} -> unique_id: {uid}");
            uid
        }
    };

    let req = build_mint_request(&unique_id);
    println!("DAC : {}", req.dac);
    println!("PW  : {}", req.pw);
    println!("UA  : {}", req.user_agent);
    println!();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("") // server expects User-agent header set by us, not reqwest's default
        .build()?;

    let resp = send_request(&client, &req).await?;
    println!("dispID: {}", resp.disp_id);
    println!("kiki body: {} bytes", resp.kiki_wire_bytes.len());

    let decoded = from_wire_form(&resp.kiki_wire_bytes)?;
    println!(
        "ciphertext: {} B, plaintext: {} B, signatureDeviceId: {} chars",
        decoded.ciphertext.len(),
        decoded.plaintext.len(),
        decoded.signature_device_id.len(),
    );
    println!("signatureDeviceId: {}", decoded.signature_device_id);

    assert_eq!(decoded.plaintext.len() >= SELF_ID_RECORD_LEN, true);
    Ok(())
}
