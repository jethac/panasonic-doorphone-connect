//! Persistent runtime configuration for `viana-ha`.
//!
//! On boot the daemon reads `config.toml` from `--config-path` (default
//! `/opt/viana-ha/config.toml`). If `[base]` is missing the daemon enters
//! **unpaired mode** — it brings up only the HTTP server with the
//! `/pair` endpoint exposed; no VIANA WSS, no heartbeats. Once pairing
//! completes the daemon writes the freshly-discovered base info back to
//! the same file and the operator (or a systemd-restart) brings it up
//! into **paired mode**.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Config {
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub base: Option<BaseConfig>,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    #[serde(default)]
    pub monitor: MonitorSettings,
    #[serde(default)]
    pub media: MediaConfig,
    #[serde(default)]
    pub behavior: BehaviorConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IdentityConfig {
    /// Path to the AES-encrypted kiki.dat. Created during pairing if absent.
    pub kiki_path: PathBuf,
    /// Panasonic root CA in PEM. Required to verify their `*.s2.vianaaws.jp`
    /// X.509 v1 chain.
    pub ca_cert_path: PathBuf,
    /// Path to the AES-encrypted PQ.key (256 bytes: RSA P+Q primes).
    #[serde(default = "default_pq_key_path")]
    pub pq_key_path: PathBuf,
    /// self-generated alps.pem
    #[serde(default = "default_alps_pem_path")]
    pub alps_pem_path: PathBuf,
    /// Optional override of the unique_id passed to the mint endpoint.
    /// Production should leave this default; tests may want determinism.
    #[serde(default)]
    pub unique_id: Option<String>,
}

fn default_pq_key_path() -> PathBuf {
    PathBuf::from("/opt/viana-ha/identity/PQ.key")
}

fn default_alps_pem_path() -> PathBuf {
    PathBuf::from("/opt/viana-ha/identity/alps.pem")
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            kiki_path: PathBuf::from("/opt/viana-ha/identity/kiki.dat"),
            ca_cert_path: PathBuf::from("/opt/viana-ha/identity/ca.pem"),
            pq_key_path: default_pq_key_path(),
            alps_pem_path: default_alps_pem_path(),
            unique_id: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct BaseConfig {
    /// 16-digit decimal viana_id of the BASE. Recovered from the base's
    /// pairing response (originally seen in `securitysettings.db`).
    pub viana_id: String,
    /// LAN IP of the base. Used to send the SIP MESSAGE pairing handshake;
    /// not strictly needed for VIANA-cloud-only operation.
    #[serde(default)]
    pub lan_ip: Option<String>,
    /// Hardware MAC of the base. For displaying / re-detection on a
    /// network with DHCP-shuffled IPs.
    #[serde(default)]
    pub mac: Option<String>,
    /// Hardware model string the base reports (e.g. "SWD505" for the
    /// VL-MWD505 family).
    #[serde(default)]
    pub model: Option<String>,
    /// Human-friendly name set during pairing (e.g. "front gate").
    #[serde(default)]
    pub display_name: Option<String>,
    /// ISO-8601 timestamp pairing finished.
    #[serde(default)]
    pub paired_at: Option<String>,
    /// Synthetic MAC the bridge presented during pair. Persisted because
    /// the SIP REGISTER digest password (`md5(MAC).upper()`) keys off it,
    /// and any future re-pair must reuse the same value.
    #[serde(default)]
    pub synthetic_mac: Option<String>,
    /// Slot the base assigned us in the WiFi-handset range (21-28).
    #[serde(default)]
    pub assigned_terminal: Option<u32>,
    /// Base's TLS certificate, returned by CGI 108. Constant per device;
    /// stashed for future direct-to-base operations.
    #[serde(default)]
    pub cert: Option<String>,
    /// Expected SHA-256 peer certificate pin (`SHA-256(modulus || signature)`)
    /// as 64 hex chars for elock TLS (`FnCheckCert`).
    #[serde(default)]
    pub peer_pin: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotMode {
    /// Return 204 No Content so HA falls back to `stream_source()` (`/stream/video`),
    /// which starts the monitor.
    Stream,
    /// Spin up a short micro-session, grab 1 JPEG frame, return it, and shut down
    /// the monitor (if it was idle).
    Micro,
    /// Return a static placeholder JPEG without starting the monitor (default).
    #[default]
    Dummy,
}

fn default_media_dir() -> String {
    "/tmp/viana-stream".to_string()
}

fn default_ring_media_dir() -> String {
    "/tmp/viana-ring".to_string()
}

fn default_micro_media_dir() -> String {
    "/tmp/viana-micro".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MediaConfig {
    #[serde(default)]
    pub client_ip : Option<String>,
    #[serde(default)]
    pub client_no : u8,
    #[serde(default = "default_media_dir")]
    pub media_dir :String,
    /// Directory where ring-triggered monitor sessions write `audio.bin` / `video.bin`.
    #[serde(default = "default_ring_media_dir")]
    pub ring_media_dir: String,
    /// Directory where `snapshot_mode = "micro"` sessions write `audio.bin` / `video.bin`.
    #[serde(default = "default_micro_media_dir")]
    pub micro_media_dir: String,
    /// When false (default), doorbell rings do not auto-start the monitor;
    /// only manual triggers (HA button / HTTP control or stream URL) do.
    #[serde(default)]
    pub answer_ring: bool,
    /// Snapshot behavior for `GET /snapshot`: `"dummy"` (default), `"micro"`, or `"stream"`.
    #[serde(default)]
    pub snapshot_mode: SnapshotMode,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            client_ip: None,
            client_no : 1,
            media_dir: default_media_dir(),
            ring_media_dir: default_ring_media_dir(),
            micro_media_dir: default_micro_media_dir(),
            answer_ring: false,
            snapshot_mode: SnapshotMode::Dummy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TgdectPing {
    Off,
    IntervalSecs(u64),
}

impl Default for TgdectPing {
    fn default() -> Self {
        Self::IntervalSecs(60)
    }
}

impl TgdectPing {
    pub fn interval(self) -> Option<std::time::Duration> {
        match self {
            Self::Off | Self::IntervalSecs(0) => None,
            Self::IntervalSecs(secs) => Some(std::time::Duration::from_secs(secs)),
        }
    }
}

impl Serialize for TgdectPing {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Off | Self::IntervalSecs(0) => serializer.serialize_str("off"),
            Self::IntervalSecs(secs) => serializer.serialize_u64(*secs),
        }
    }
}

impl<'de> Deserialize<'de> for TgdectPing {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = TgdectPing;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(r#""off" or a number of seconds (e.g. 60)"#)
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(if v == 0 {
                    TgdectPing::Off
                } else {
                    TgdectPing::IntervalSecs(v)
                })
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom("tgdect_ping cannot be negative"));
                }
                self.visit_u64(v as u64)
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                if !v {
                    Ok(TgdectPing::Off)
                } else {
                    Ok(TgdectPing::default())
                }
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.eq_ignore_ascii_case("off") {
                    return Ok(TgdectPing::Off);
                }
                let secs: u64 = trimmed.parse().map_err(|_| {
                    E::custom(format!("invalid tgdect_ping value {v:?}: expected \"off\" or seconds"))
                })?;
                self.visit_u64(secs)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct BehaviorConfig {
    /// Periodic `tgdect` LAN probe frequency in seconds, or `"off"` to disable.
    /// Defaults to `60`.
    #[serde(default)]
    pub tgdect_ping: TgdectPing,
}


#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    /// Address:port the local HTTP API binds to. 0.0.0.0:7878 by default so
    /// the debug client can reach the daemon from elsewhere on the LAN /
    /// Tailscale; HA running on the same box hits it via 127.0.0.1.
    pub listen: String,
    /// Bearer token required on every HTTP request. Auto-generated on
    /// first run and persisted; rotate by deleting from the file and
    /// restarting the daemon.
    pub auth_token: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:7878".to_string(),
            auth_token: random_token(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HeartbeatConfig {
    /// VIANA cloud has been seen to drop idle WSS at ~25s; the legitimate
    /// app polls every ~200ms but 10s is plenty for our use case.
    pub interval_secs: u64,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self { interval_secs: 10 }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MonitorSettings {
    /// How long to wait for the base's `connect` SDP response after sending
    /// a monitor kick. Some bases (e.g. VL-MWH710) can take ~6s when a
    /// `getState` heartbeat overlaps, so default is 12s.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

fn default_connect_timeout_secs() -> u64 {
    12
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            connect_timeout_secs: default_connect_timeout_secs(),
        }
    }
}

impl Config {
    /// Load from disk. Returns an empty (default) Config if the file is
    /// missing, so the daemon can boot in unpaired mode and the operator
    /// can pair via the HTTP API. Returns an error only on parse failure.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text)
                .with_context(|| format!("parsing {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(anyhow::Error::from(e).context(format!("reading {}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let text = toml::to_string_pretty(self).context("serialising config")?;
        // Atomic write: stage to .tmp, fsync-ish via rename. Token is in
        // here, mode 0600 if we can.
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path).with_context(|| format!("renaming {}", tmp.display()))?;
        Ok(())
    }

    pub fn is_paired(&self) -> bool {
        self.base.is_some()
    }
}

fn random_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}


