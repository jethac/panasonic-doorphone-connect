//! `viana-ha` — VIANA-cloud-direct doorphone bridge daemon.
//!
//! On startup:
//!   1. Load `kiki.dat` from disk (mint a fresh one on first boot if missing).
//!   2. Decrypt → derive `signatureDeviceId`.
//!   3. POST to `mcn.s2.vianaaws.jp/mcn/api/getUrl` with that auth header to
//!      obtain our partition's persistent kick WSS URL.
//!   4. Open the WSS, hold it open, log every incoming kick frame as JSON to
//!      stdout (and parse it for diagnostic purposes).
//!
//! TLS: Panasonic's `*.s2.vianaaws.jp` leaf cert and the CA that issued it are
//! both X.509 **v1** (issued 2015-2021, expire 2026-2065). Modern rustls/webpki
//! refuses to even parse v1 certs. We therefore use OS-native TLS (Schannel on
//! Windows, OpenSSL on Linux, SecureTransport on macOS) which is more lenient,
//! and explicitly add the Panasonic CA as an extra trust anchor.
//!
//! Headless daemon: mint/load identity, hold the VIANA WSS, expose a local
//! HTTP API for the Home Assistant custom component.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use std::net::{IpAddr};
use std::collections::HashMap;

use anyhow::{Context, Result};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncBufReadExt;
use tokio::sync::{broadcast};
use tokio_tungstenite::Connector;
use tracing::{debug, error, info, warn};
use viana_protocol::{elb, kick};
use viana_protocol::{
    elb,
    kick,
    lock::{
        DecryptedElockMessage,
        ElockSecureSession,
        ensure_provisioned,
    },
    mint::DEFAULT_UNIQUE_ID,
    vianaip
};
use viana_protocol::local_cgi::DevmClient;
use crate::identity::DaemonIdentity;

mod config;
mod http;
mod identity;
mod media_hub;


/// Process-wide broadcast bus for structured daemon events. Set once at
/// startup; every `emit_event` and ring-detection println pushes here so
/// the HTTP `/events` SSE endpoint can fan them out to subscribers (the
/// HA integration's coordinator, the debug client, etc.).
static EVENT_BUS: OnceLock<broadcast::Sender<serde_json::Value>> = OnceLock::new();

fn event_bus() -> Option<&'static broadcast::Sender<serde_json::Value>> {
    EVENT_BUS.get()
}

/// Commands accepted on stdin (one JSON object per line). The daemon stays
/// alive between calls — the parent (Tauri UI) sends `start_monitor` /
/// `stop_monitor` to drive the media plane up and down without restarting
/// authentication, heartbeats, or the WSS connection. EOF on stdin is
/// treated as `quit`.
#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonCommand {
    StartMonitor {
        media_dir: String,
        #[serde(default)]
        door_no: Option<u32>,
        #[serde(default)]
        duration_secs: Option<u64>,
    },
    StopMonitor,
    LockState,
    Quit,
}

/// Structured events the daemon emits to stdout (newline-delimited JSON).
/// These are in addition to the existing `doorphone.ring` and ad-hoc tracing
/// output. The Tauri shell consumes these to drive UI state transitions
/// without scraping log strings.
#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum DaemonEvent<'a> {
    /// First emitted once the WSS auth handshake completes.
    Ready,
    /// Emitted right before the daemon sends the connect kick to the base.
    MonitorStarting { media_dir: &'a str },
    /// Emitted after the monitor session ends (clean disconnect or error).
    MonitorEnded {
        media_dir: &'a str,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

fn emit_event(event: DaemonEvent<'_>) {
    let value = serde_json::to_value(&event).unwrap_or(serde_json::Value::Null);
    println!("{value}");
    if let Some(bus) = event_bus() {
        let _ = bus.send(value);
    }
}

/// Same shape as `emit_event` but for raw JSON values (used for the
/// in-flight `doorphone.ring` and inbound-kick payloads we already build
/// as `serde_json::Value`).
fn emit_value(value: serde_json::Value) {
    println!("{value}");
    if let Some(bus) = event_bus() {
        let _ = bus.send(value);
    }
}

#[derive(Parser, Debug)]
#[command(name = "viana-ha", about = "VIANA-direct doorphone bridge daemon")]
struct Args {
    /// Path to the persistent runtime config file. Defaults to
    /// `/opt/viana-ha/config.toml`. Created with sensible defaults if missing
    /// — daemon then boots in unpaired mode (HTTP only, /pair available).
    #[arg(long, env = "VIANA_CONFIG", default_value = "/opt/viana-ha/config.toml")]
    config_path: PathBuf,

    // ----- back-compat overrides -----
    // The fields below let the existing systemd unit + ad-hoc CLI invocations
    // keep working while we transition to the config-file path. Any field
    // that's specified on the command line wins over what's in config.toml.
    /// Override `[identity].kiki_path` from config.
    #[arg(long, env = "VIANA_KIKI_PATH")]
    kiki_path: Option<PathBuf>,
    /// Override `[identity].ca_cert_path` from config.
    #[arg(long, env = "VIANA_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// Override the unique_id used for fresh identity minting. (default: random)
    #[arg(long)]
    unique_id: Option<String>,
    /// Override `[base].viana_id` from config. Presence of this *or* a
    /// `[base]` table in config.toml puts the daemon in paired mode.
    #[arg(long, env = "VIANA_BASE_ID")]
    base_viana_id: Option<String>,
    /// Override `[heartbeat].interval_secs` from config.
    #[arg(long, env = "VIANA_HEARTBEAT_SECS")]
    heartbeat_secs: Option<u64>,

    /// Local IPv4 to put in the phone-side SDP. Auto-detected if omitted.
    #[arg(long, env = "VIANA_LOCAL_IP")]
    client_ip: Option<String>,
    /// Where it audio.bin / video.bin.
    #[arg(long, env = "VIANA_MEDIA_DIR")]
    media_dir: Option<PathBuf>,

    // ----- one-shot CLI knobs (not in config) -----
    /// Send a monitor-connect kick immediately after auth. Convenient for
    /// capture jobs; the HA integration uses the HTTP API instead.
    #[arg(long)]
    monitor_on_connect: bool,
    /// Upper bound on duration for `--monitor-on-connect`. 0 = until stop.
    #[arg(long, default_value = "10")]
    monitor_secs: u64,
    /// Which door's camera to monitor (CLI one-shot only).
    #[arg(long, default_value = "1")]
    door_no: u32,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,viana_ha=debug,viana_protocol=debug".parse().unwrap()),
        )
        .compact()
        .init();

    let args = Args::parse();
    info!(config = %args.config_path.display(), "starting viana-ha daemon");

    // Load (or initialise) the on-disk config. CLI overrides applied below
    // are kept in-memory only — they don't write back to config.toml so
    // back-compat ExecStart= lines won't accidentally lock in a new shape.
    let mut cfg = config::Config::load(&args.config_path)
        .with_context(|| format!("loading {}", args.config_path.display()))?;
    let was_default = !args.config_path.exists();
    if was_default {
        // Persist the freshly-generated auth_token + defaults so the HA
        // integration on the same box can read it.
        cfg.save(&args.config_path)
            .with_context(|| format!("writing initial config to {}", args.config_path.display()))?;
        info!(path = %args.config_path.display(), "wrote initial config");
    }
    if let Some(p) = &args.kiki_path {
        cfg.identity.kiki_path = p.clone();
    }
    if let Some(p) = &args.ca_cert {
        cfg.identity.ca_cert_path = p.clone();
    }
    if let Some(u) = &args.unique_id {
        cfg.identity.unique_id = Some(u.clone());
    }
    if let Some(id) = &args.base_viana_id {
        // CLI override implies "treat as paired with this base id". Anything
        // else (LAN IP, model) stays as whatever's in the config file.
        cfg.base = Some(cfg.base.clone().unwrap_or_default()).map(|mut b| {
            b.viana_id = id.clone();
            b
        });
    }
    if let Some(hb) = args.heartbeat_secs {
        cfg.heartbeat.interval_secs = hb;
    }

    let client_ip = args
        .client_ip
        .as_deref()
        .or(cfg.media.client_ip.as_deref())
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
    let base_ip = cfg
        .base
        .as_ref()
        .and_then(|b| b.lan_ip.as_deref())
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
    vianaip::configure(client_ip, base_ip);


    // Process-wide event bus. Capacity is intentionally large enough to
    // ride out a slow SSE subscriber for a few seconds without dropping.
    let (bus_tx, _bus_rx) = broadcast::channel::<serde_json::Value>(256);
    EVENT_BUS
        .set(bus_tx.clone())
        .map_err(|_| anyhow::anyhow!("event bus already initialised"))?;

    // Stdin reader: parse one JSON command per line. EOF doesn't quit (so
    // systemd's `StandardInput=null` is fine); the daemon also accepts
    // commands via the HTTP API now.
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<DaemonCommand>(16);
    let cmd_tx_for_stdin = cmd_tx.clone();
    tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<DaemonCommand>(trimmed) {
                        Ok(cmd) => {
                            if cmd_tx_for_stdin.send(cmd).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => warn!(line = trimmed, error = %e, "ignoring bad daemon command"),
                    }
                }
                Ok(None) | Err(_) => {
                    // EOF or read error: just stop reading. We deliberately
                    // do NOT send Quit here so the daemon survives being
                    // launched by systemd with `StandardInput=null` (default
                    // for service units). For interactive/desktop usage,
                    // send `{"cmd":"quit"}` explicitly or signal the process.
                    break;
                }
            }
        }
    });

    // Back-compat: --monitor-on-connect injects an immediate StartMonitor so
    // existing CLI invocations (one-shot scripts, capture jobs) keep working.
    if args.monitor_on_connect {
        let media_dir = args
            .media_dir
            .clone()
            .unwrap_or_else(|| {
                PathBuf::from(format!(
                    "monitor_{}",
                    chrono_compat_timestamp().replace(':', "-").replace('.', "-")
                ))
            })
            .to_string_lossy()
            .into_owned();
        let _ = cmd_tx
            .send(DaemonCommand::StartMonitor {
                media_dir,
                door_no: Some(args.door_no),
                duration_secs: Some(args.monitor_secs),
            })
            .await;
        if args.monitor_secs > 0 {
            // Schedule an automatic StopMonitor at the deadline. With the new
            // architecture the monitor session no longer hard-bounds itself
            // on a duration — that's what stop commands are for. Keep this
            // safety net for legacy CLI usage.
            let cmd_tx_deadline = cmd_tx.clone();
            let secs = args.monitor_secs;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(secs)).await;
                let _ = cmd_tx_deadline.send(DaemonCommand::StopMonitor).await;
            });
        }
    }

    // Wrap the live config in an Arc<Mutex<>> so the HTTP API and the
    // kick loop can both read/write it. The pair endpoint mutates `base`
    // and persists; the kick loop only reads at startup.
    let cfg_shared = Arc::new(tokio::sync::Mutex::new(cfg.clone()));

    // Daemon-wide media hub — broadcast channels for inbound base media,
    // talker state for outbound mic input. Shared between run_monitor
    // and the HTTP API. See media_hub.rs.
    let media_hub = media_hub::MediaHub::new();

    // Always bring up the HTTP API — even in unpaired mode the integration
    // needs `/state` and `/pair` to be reachable.
    let http_state = http::ApiState {
        config: cfg_shared.clone(),
        config_path: args.config_path.clone(),
        cmd_tx: cmd_tx.clone(),
        events: bus_tx.clone(),
        media_hub: media_hub.clone(),
    };
    let http_handle = tokio::spawn(async move {
        if let Err(e) = http::serve(http_state).await {
            error!("HTTP API server stopped: {e:#}");
        }
    });

    // Unpaired = no `[base]` in config and no --base-viana-id CLI override.
    // We don't try to talk to VIANA in this state; the operator drives a
    // pair through the HTTP API and restarts the daemon (the pair handler
    // writes config.toml, systemd handles the rest).
    if !cfg.is_paired() {
        warn!("daemon is unpaired — only the HTTP API is running. POST /pair to start pairing.");
        emit_event(DaemonEvent::Ready); // surface to subscribers; helps the integration know we're alive
        // Park the main thread on the HTTP server. The stdin reader keeps
        // draining commands but they'll mostly be no-ops without a session.
        let _ = http_handle.await;
        return Ok(());
    }

    let client_ip = match &args.client_ip {
        Some(ip) => ip.clone(),
        None => vianaip::resolve_local_ip_str().await,
    };

    let panasonic_ca_pem = std::fs::read(&cfg.identity.ca_cert_path)
        .with_context(|| format!("reading Panasonic CA from {}", cfg.identity.ca_cert_path.display()))?;
    let panasonic_ca = native_tls::Certificate::from_pem(&panasonic_ca_pem)
        .context("parsing Panasonic CA PEM")?;

    let identity_loaded =
        identity::load_or_mint_with_disp_id(&cfg.identity.kiki_path, cfg.identity.unique_id.as_deref())
            .await
            .context("identity bootstrap")?;
    let signature_device_id = identity_loaded.signature_device_id.clone();
    info!(
        sig_dev_id_prefix = &signature_device_id[..32],
        mac = %identity_loaded.synthetic_mac,
        "identity loaded"
    );

    let elb_client = build_panasonic_https_client(&panasonic_ca)?;
    let elb_resp = elb::get_url(&elb_client, &signature_device_id)
        .await
        .context("ELB getUrl")?;
    info!(
        kick_url = %elb_resp.kick_url,
        irca_host = ?elb_resp.irca_host,
        irca_port = ?elb_resp.irca_port,
        unlock_supported = elb_resp.unlock_supported,
        "ELB getUrl ok"
    );

    let base_cfg = cfg
        .base
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("paired mode but config.base is missing"))?;
    let base_viana_id = base_cfg.viana_id.clone();
    let base_mac = base_cfg.mac.clone();

    // Spawn the long-running SIP maintenance task. Mirrors what /pair
    // already does post-CGI; this is the same logic for the case where
    // the daemon was already paired and just restarted (systemd, deploy,
    // host reboot). Without it, the base sees us go SIP-quiet across
    // restarts — observable in any per-base telemetry.
    //
    // Best-effort: if the REGISTER cycle fails (e.g. our slot got
    // reassigned during a long outage), log loudly and continue with
    // WSS-only. The user's only recovery is then to re-pair via HA UI.
    let (base_lan_ip, lan_ip_changed) = resolve_base_lan_ip(base_cfg).await?;
    if lan_ip_changed {
        let mut guard = cfg_shared.lock().await;
        if let Some(b) = guard.base.as_mut() {
            b.lan_ip = Some(base_lan_ip.to_string());
        }
        if let Err(e) = guard.save(&args.config_path) {
            warn!(err = %e, "could not persist updated base.lan_ip to config.toml");
        } else {
            info!(base_lan_ip = %base_lan_ip, "persisted updated base.lan_ip to config.toml");
        }
    }

    if let Err(e) =
        spawn_startup_sip_maintenance(&identity_loaded, &cfg, base_cfg, base_lan_ip, &client_ip).await
    {
        warn!(
            err = %e,
            "SIP maintenance setup failed on startup — continuing in WSS-only mode. \
             Base will see us as SIP-dead until next /pair."
        );
        emit_value(serde_json::json!({
            "event": "sip.unhealthy",
            "reason": format!("{e:#}"),
        }));
    }

    let local_pin = ensure_provisioned(
        &unique_id,
        &cfg.identity.pq_key_path,
        &cfg.identity.alps_pem_path,
    )
    .context("provisioning elock PQ.key / alps.pem")?;
    info!(local_pin = %hex::encode(local_pin), "elock local cert pin");
    let devm = DevmClient::new(
        base_lan_ip,
        identity_loaded.synthetic_mac.clone(),
        identity_loaded.disp_id.clone(),
    )?;

    let resp = devm.register_108(&unique_id.to_string(), local_pin).await?;
    info!("pin registration attempt {:#?}", resp);
    let expected_base_cert_b64 = resp.cert();

    let client_no: u8 = cfg.media.client_no;

    let mut session = SessionConfig {
        kick_url: elb_resp.kick_url,
        signature_device_id,
        base_viana_id: Arc::new(std::sync::RwLock::new(base_viana_id)),
        base_mac,
        heartbeat: Duration::from_secs(cfg.heartbeat.interval_secs),
        monitor_connect_timeout: Duration::from_secs(cfg.monitor.connect_timeout_secs.max(1)),
        client_ip,
        client_no,
        default_door_no: args.door_no,
        ring_media_dir: cfg.media.ring_media_dir.clone(),
        answer_ring: cfg.media.answer_ring,
        cfg_shared: cfg_shared.clone(),
        config_path: args.config_path.clone(),
        pq_key_path: cfg.identity.pq_key_path.clone(),
        alps_pem_path: cfg.identity.alps_pem_path.clone(),
        expected_base_cert_b64,
    };

    let tgdect_handle = spawn_tgdect_probe_loop(
        base_mac.clone(),
        cfg.behavior.tgdect_ping,
    );

    let kick_result = run_kick_loop(
        &identity_loaded,
        &mut session,
        &elb_client,
        &panasonic_ca,
        cmd_rx,
        media_hub,
        cmd_tx.clone(),
    )
    .await;
    if let Some(h) = tgdect_handle {
        h.abort();
    }
    http_handle.abort();
    let _ = http_handle.await;
    kick_result
}

/// Resolve the Panasonic base's current LAN IP via one-shot `tgdect` broadcast,
/// falling back to the persisted `base.lan_ip` if no probe response arrives.
/// Returns `(ip, changed)` so callers can persist DHCP lease moves automatically.
async fn resolve_base_lan_ip(
    base_cfg: &config::BaseConfig,
) -> anyhow::Result<(std::net::Ipv4Addr, bool)> {
    use std::net::Ipv4Addr;
    let saved: Option<Ipv4Addr> = base_cfg
        .lan_ip
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok());

    match viana_protocol::discover::probe_once().await {
        Ok(Some((found, _status))) => {
            let mac_matches = base_cfg
                .mac
                .as_deref()
                .map(|m| m.eq_ignore_ascii_case(&found.mac))
                .unwrap_or(true);
            if mac_matches {
                let changed = saved != Some(found.lan_ip);
                if changed {
                    info!(
                        old = ?saved,
                        new = %found.lan_ip,
                        mac = %found.mac,
                        "base LAN IP changed on DHCP; using discovered IP"
                    );
                }
                return Ok((found.lan_ip, changed));
            }
            warn!(
                expected_mac = ?base_cfg.mac,
                found_mac = %found.mac,
                found_ip = %found.lan_ip,
                "tgdect probe answered by different MAC; keeping saved base.lan_ip"
            );
        }
        Ok(None) => debug!("tgdect startup probe got no reply; using saved base.lan_ip"),
        Err(e) => debug!(err = %e, "tgdect startup probe failed; using saved base.lan_ip"),
    }

    let ip = saved
        .ok_or_else(|| anyhow::anyhow!("base.lan_ip missing or invalid in config.toml"))?;
    Ok((ip, false))
}

/// Bring up the SIP REGISTER cycle on daemon startup (paired mode) and
/// spawn the long-running maintenance task. Skips MESSAGE bootstrap
/// entirely — the base remembers us via the persisted CGI 108 state +
/// our stable synthetic MAC, so REGISTER alone is enough to claim our
/// slot back.
async fn spawn_startup_sip_maintenance(
    identity_loaded:&DaemonIdentity,
    cfg: &config::Config,
    base_cfg: &config::BaseConfig,
    base_lan_ip: std::net::Ipv4Addr,
    client_ip: &str,
) -> anyhow::Result<()> {
    use std::net::Ipv4Addr;
    use viana_protocol::sip::{self, PairContext};

    let _ = cfg; // reserved for future use (e.g. heartbeat-interval override)

    let local_ip: Ipv4Addr = client_ip
        .parse()
        .context("client_ip from auto-detect is not a valid IPv4")?;
    let terminal_hint = base_cfg.assigned_terminal.unwrap_or(21);

    let sock = std::sync::Arc::new(
        tokio::net::UdpSocket::bind((local_ip, 0))
            .await
            .context("bind SIP REGISTER socket")?,
    );
    let local_port = sock.local_addr()?.port();
    info!(
        local_ip = %local_ip,
        local_port,
        base_lan_ip = %base_lan_ip,
        terminal_hint,
        mac = %identity_loaded.synthetic_mac,
        "startup SIP REGISTER bound; running cycle"
    );

    // PairContext::new generates a fresh Call-ID + from-tag — exactly
    // what we want; the maintenance loop uses these for the lifetime
    // of this socket's registration.
    let ctx = PairContext::new(
        base_lan_ip,
        local_ip,
        local_port,
        identity_loaded.synthetic_mac.clone(),
        // phone_name only appears in MESSAGE which we're skipping; pass
        // a sentinel so log lines show something reasonable.
        "viana-ha-startup".to_string(),
    );

    let reg_result = sip::register(&*sock, &ctx, terminal_hint)
        .await
        .context("startup REGISTER cycle")?;
    info!(
        terminal = reg_result.terminal,
        "startup REGISTER complete; spawning maintenance task"
    );

    tokio::spawn(async move {
        if let Err(e) = sip::maintain_registration(sock, ctx, reg_result).await {
            warn!(err = %e, "startup-spawned SIP maintenance task exited");
        }
    });
    Ok(())
}

#[derive(Clone)]
struct SessionConfig {
    kick_url: String,
    signature_device_id: String,
    /// Shared across the heartbeat task and inbound kick handler so passive
    /// WSS learning (when CGI 108 returned an empty `vianaID`) takes effect
    /// immediately without restarting the daemon.
    base_viana_id: Arc<std::sync::RwLock<String>>,
    base_mac: Option<String>,
    heartbeat: Duration,
    monitor_connect_timeout: Duration,
    client_ip: String,
    client_no: u8,
    default_door_no: u32,
    ring_media_dir: String,
    answer_ring: bool,
    cfg_shared: Arc<tokio::sync::Mutex<config::Config>>,
    config_path: PathBuf,
    pq_key_path: PathBuf,
    alps_pem_path: PathBuf,
    expected_base_cert_b64: Option<String>,
}

fn spawn_tgdect_probe_loop(
    base_mac: Option<String>,
    tgdect_ping: config::TgdectPing,
) -> Option<tokio::task::JoinHandle<()>> {
    let Some(interval) = tgdect_ping.interval() else {
        info!("periodic tgdect probe disabled (behavior.tgdect_ping = off)");
        return None;
    };
    let Some(base_mac) = base_mac else {
        warn!("base.mac not configured; skipping periodic tgdect probes");
        return None;
    };

    info!(interval_s = interval.as_secs(), mac = %base_mac, "spawning periodic tgdect probe loop");
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            let res1 = viana_protocol::discover::probe_once_mac(&base_mac).await;
            info!(mac = %base_mac, result = ?res1, "tgdect probe (base MAC)");
            if let Some(mac_plus_one) = increment_mac(&base_mac) {
                let res2 = viana_protocol::discover::probe_once_mac(&mac_plus_one).await;
                info!(mac = %mac_plus_one, result = ?res2, "tgdect probe (base MAC + 1)");
            } else {
                warn!(mac = %base_mac, "could not parse base_mac to compute MAC + 1");
            }
        }
    }))
}

fn resolve_base_lan_ipv4(base_cfg: &config::BaseConfig) -> Result<std::net::Ipv4Addr> {
    base_cfg
        .lan_ip
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("base.lan_ip missing in config.toml"))?
        .parse()
        .context("base.lan_ip is not a valid IPv4")
}


impl SessionConfig {
    fn current_base_viana_id(&self) -> String {
        self.base_viana_id.read().unwrap().clone()
    }
}

#[derive(Clone)]
struct MonitorConfig {
    client_ip: String,
    client_no: u8,
    media_dir: PathBuf,
    door_no: u32,
    duration: Duration,
    connect_timeout: Duration,
    /// Set to `true` by `stop_monitor` to wind the RTP loops down promptly.
    stop: tokio::sync::watch::Receiver<bool>,
}

/// reqwest client backed by OS-native TLS, with the Panasonic v1 CA added as
/// an extra trust anchor so it'll accept `mcn.s2.vianaaws.jp`.
fn build_panasonic_https_client(ca: &native_tls::Certificate) -> Result<reqwest::Client> {
    let connector = native_tls::TlsConnector::builder()
        .add_root_certificate(ca.clone())
        .build()
        .context("building native-tls connector")?;
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .use_preconfigured_tls(connector)
        .build()?)
}



/// Connect, hold, and log. Reconnects with exponential backoff (capped) on
/// disconnect. Run forever; only Ctrl-C, Quit command, or stdin EOF exits.
async fn run_kick_loop(
    identity_loaded: &DaemonIdentity,
    session: &mut SessionConfig,
    elb_client: &reqwest::Client,
    panasonic_ca: &native_tls::Certificate,
    cmd_rx: tokio::sync::mpsc::Receiver<DaemonCommand>,
    media_hub: Arc<media_hub::MediaHub>,
    cmd_tx_self: tokio::sync::mpsc::Sender<DaemonCommand>,
) -> Result<()> {
    let connector = native_tls::TlsConnector::builder()
        .add_root_certificate(panasonic_ca.clone())
        .build()
        .context("WSS native-tls connector")?;

    // The command receiver lives across reconnects. connect_and_pump borrows
    // it; if we lose the WSS we keep any commands queued on the channel.
    let cmd_rx = std::sync::Arc::new(tokio::sync::Mutex::new(cmd_rx));
    let mut backoff = Duration::from_secs(2);
    let max_backoff = Duration::from_secs(60);
    let mut first_attempt = true;
    loop {
        if first_attempt {
            first_attempt = false;
        } else {
            match elb::get_url(elb_client, &session.signature_device_id).await {
                Ok(resp) => {
                    if resp.kick_url != session.kick_url {
                        info!(
                            old = %session.kick_url,
                            new = %resp.kick_url,
                            "ELB getUrl rotated kick WSS partition"
                        );
                        session.kick_url = resp.kick_url;
                    }
                }
                Err(e) => {
                    warn!("ELB getUrl refresh failed: {e:#}; keeping current kick_url");
                }
            }
        }
        info!(kick_url = %session.kick_url, "connecting kick WSS");
        match connect_and_pump(
            identity_loaded,
            session,
            connector.clone(),
            cmd_rx.clone(),
            media_hub.clone(),
            cmd_tx_self.clone(),
        )
        .await
        {
            Ok(LoopExit::Quit) => {
                info!("quit command received; exiting");
                return Ok(());
            }
            Ok(LoopExit::Reconnect) => {
                warn!("kick WSS closed; reconnecting");
                backoff = Duration::from_secs(2);
            }
            Err(e) => {
                error!("kick WSS error: {e:#}; reconnecting in {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        }

        if tokio::signal::ctrl_c().now_or_never_ok() {
            info!("ctrl-c; exiting");
            return Ok(());
        }
    }
}

enum LoopExit {
    /// WSS dropped — outer loop should reconnect.
    Reconnect,
    /// Daemon was asked to quit (stdin EOF or explicit Quit command).
    Quit,
}

async fn connect_and_pump(
    identity_loaded: &DaemonIdentity,
    session: &SessionConfig,
    connector: native_tls::TlsConnector,
    cmd_rx: std::sync::Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<DaemonCommand>>>,
    media_hub: Arc<media_hub::MediaHub>,
    cmd_tx_self: tokio::sync::mpsc::Sender<DaemonCommand>,
) -> Result<LoopExit> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message;

    let mut req = session.kick_url.as_str().into_client_request()?;
    req.headers_mut().insert(
        "Authorization",
        format!("Basic {}", session.signature_device_id).parse()?,
    );

    let (ws, response) = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_tungstenite::connect_async_tls_with_config(
            req,
            None,
            false,
            Some(Connector::NativeTls(connector)),
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("WSS connect timed out after 20s"))??;
    info!(
        status = %response.status(),
        "WSS handshake complete"
    );

    let (mut sink, mut stream) = ws.split();

    let (sender_tx, mut sender_rx) = tokio::sync::mpsc::channel::<String>(64);

    let send_loop = tokio::spawn(async move {
        while let Some(xml) = sender_rx.recv().await {
            debug!(bytes = xml.len(), "WSS send");
            if let Err(e) = sink.send(Message::Text(xml.into())).await {
                error!("WSS send: {e}");
                break;
            }
        }
    });

    // Step 1: inner-auth XML. Without this the server drops us
    // after ~25 s with resultCode=103.
    {
        let xml = format!(
            "<request>\n<command>auth</command>\n<authentication>Basic {}</authentication>\n</request>",
            session.signature_device_id
        );
        sender_tx
            .send(xml)
            .await
            .map_err(|e| anyhow::anyhow!("send auth: {e}"))?;
        info!("sent inner-auth request");
    }

    // Step 2: kickTerminal getState — wakes the base up so subsequent kicks
    // route correctly. If `base.viana_id` is empty (e.g. CGI 108 returned an
    // empty body on VL-MWH710), skip sending getState to avoid resultCode=102
    // and wait passively on WSS to learn the 16-digit ID from the first
    // inbound notice (such as a doorbell press).
    {
        let base_id = session.current_base_viana_id();
        if base_id.trim().is_empty() {
            warn!(
                "base.viana_id is empty — waiting passively on WSS to learn it from the first \
                 inbound base notice (e.g. press the doorbell once)"
            );
        } else {
            let xml = kick::build_get_state_kick(&base_id);
            sender_tx
                .send(xml)
                .await
                .map_err(|e| anyhow::anyhow!("send initial kick: {e}"))?;
            info!("sent initial getState");
        }
    }

    emit_event(DaemonEvent::Ready);

    // Heartbeat task.
    let hb_tx = sender_tx.clone();
    let hb_base = Arc::clone(&session.base_viana_id);
    let hb_interval = session.heartbeat;
    let hb_loop = tokio::spawn(async move {
        let mut tick = tokio::time::interval(hb_interval);
        tick.tick().await;
        loop {
            tick.tick().await;
            let base_id = hb_base.read().unwrap().clone();
            if base_id.trim().is_empty() {
                debug!("skipping getState heartbeat while base.viana_id is empty");
                continue;
            }
            let xml = kick::build_get_state_kick(&base_id);
            if hb_tx.send(xml).await.is_err() {
                debug!("heartbeat channel closed");
                return;
            }
        }
    });

    // Active monitor session — at most one at a time. The stop_tx half is
    // held here so StopMonitor can flip its watch; the join handle is kept
    // so we can await graceful disconnect before reporting MonitorEnded.
    let mut active: Option<ActiveMonitor> = None;


    let elock_session = Arc::new(tokio::sync::Mutex::new(
        ElockSecureSession::new(
            &session.base_viana_id,
            &identity_loaded.disp_id,
            &session.alps_pem_path,
            &session.pq_key_path,
            None,          // do not verify the base's certificate
            true,
        )
        .context("init elock TLS session")?
        .with_expected_base_cert(session.expected_base_cert_b64.clone()),
    ));

    // Pump WSS messages and stdin commands in lockstep. We hold the cmd_rx
    // mutex for the duration of this connection so messages aren't lost; on
    // exit the lock drops and the next connect_and_pump grabs it again.
    let mut cmd_rx_guard = cmd_rx.lock().await;
    let exit = loop {
        tokio::select! {
            ws_msg = stream.next() => {
                let Some(msg) = ws_msg else {
                    break LoopExit::Reconnect;
                };
                match msg {
                    Ok(Message::Text(text)) => {
                        handle_kick_text(session, &text, "in", &sender_tx, &cmd_tx_self, active.is_some(), &elock_session).await;
                    }
                    Ok(Message::Binary(bin)) => match std::str::from_utf8(&bin) {
                        Ok(text) => handle_kick_text(session, text, "in", &sender_tx, &cmd_tx_self, active.is_some(), &elock_session).await,
                        Err(_) => warn!(
                            bytes = bin.len(),
                            "non-UTF8 binary frame; raw hex={}",
                            hex::encode(&bin[..bin.len().min(64)])
                        ),
                    },
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => {}
                    Ok(Message::Close(frame)) => {
                        info!(?frame, "server closed");
                        break LoopExit::Reconnect;
                    }
                    Err(e) => {
                        warn!("WSS recv error: {e}");
                        break LoopExit::Reconnect;
                    }
                }
            }
            cmd = cmd_rx_guard.recv() => {
                let Some(cmd) = cmd else {
                    // cmd channel closed — the stdin watcher exited. Treat
                    // as Quit.
                    break LoopExit::Quit;
                };
                match cmd {
                    DaemonCommand::StartMonitor { media_dir, door_no, duration_secs } => {
                        if active.is_some() {
                            warn!("ignoring StartMonitor — a session is already active");
                            continue;
                        }
                        let media_dir = PathBuf::from(media_dir);
                        if let Err(e) = tokio::fs::create_dir_all(&media_dir).await {
                            warn!(?e, ?media_dir, "create_dir_all failed");
                            continue;
                        }
                        let door = door_no.unwrap_or(session.default_door_no);
                        let secs = duration_secs.unwrap_or(0);
                        // Cap at 12h to prevent a wedged client from pinning
                        // the call open forever.
                        let duration = if secs == 0 {
                            Duration::from_secs(12 * 60 * 60)
                        } else {
                            Duration::from_secs(secs)
                        };
                        let base = session.current_base_viana_id();
                        if base.trim().is_empty() {
                            warn!("ignoring StartMonitor — base.viana_id has not been learned yet");
                            continue;
                        }
                        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                        let cfg = MonitorConfig {
                            client_ip: session.client_ip.clone(),
                            media_dir: media_dir.clone(),
                            client_no : session.client_no.clone(),
                            door_no: door,
                            duration,
                            connect_timeout: session.monitor_connect_timeout,
                            stop: stop_rx,
                        };
                        let tx = sender_tx.clone();
                        let base_viana_id = session.current_base_viana_id();
                        let media_dir_str = media_dir.to_string_lossy().into_owned();
                        emit_event(DaemonEvent::MonitorStarting { media_dir: &media_dir_str });
                        emit_value(serde_json::json!({
                            "event": "monitor.started",
                            "ts": chrono_compat_timestamp(),
                            "phase": "preview",
                        }));
                        media_hub.set_phase(media_hub::MonitorPhase::Preview);
                        let media_dir_for_task = media_dir_str.clone();
                        let hub_for_task = media_hub.clone();
                        let session_owned = session.clone();
                        let identity_owned = identity_loaded.clone();

                        let handle = tokio::spawn(async move {
                            let monitor_session = session_owned;
                            let monitor_identity = identity_owned;
                            let result = run_monitor(tx,  base_viana_id, 
                                cfg , 
                                &monitor_session,
                                &monitor_identity,
                                hub_for_task.clone()).await;
                            let (ok, err) = match &result {
                                Ok(()) => (true, None),
                                Err(e) => (false, Some(format!("{e:#}"))),
                            };
                            emit_event(DaemonEvent::MonitorEnded {
                                media_dir: &media_dir_for_task,
                                ok,
                                error: err.clone(),
                            });
                            emit_value(serde_json::json!({
                                "event": "monitor.ended",
                                "ts": chrono_compat_timestamp(),
                                "ok": ok,
                                "error": err,
                            }));
                            hub_for_task.set_phase(media_hub::MonitorPhase::Idle);
                            // Drop any lingering talkers + outbound ctx — the
                            // session ended, all bets are off.
                            {
                                let mut st = hub_for_task.state.lock().await;
                                st.talkers.clear();
                                st.outbound = None;
                            }
                            result
                        });
                        active = Some(ActiveMonitor {
                            stop_tx,
                            handle,
                            media_dir: media_dir_str,
                        });
                    }
                    DaemonCommand::StopMonitor => {
                        if let Some(am) = active.take() {
                            let _ = am.stop_tx.send(true);
                            // Don't await — let the monitor flush its
                            // disconnect kick and exit on its own. The
                            // MonitorEnded event will fire when it does.
                            tokio::spawn(async move {
                                let _ = am.handle.await;
                            });
                        } else {
                            debug!("StopMonitor with no active session — noop");
                        }
                    }
                    DaemonCommand::LockState => {
                        let mut elock = elock_session.lock().await;
                        if let Err(e) = elock.request_elock_state(&sender_tx).await {
                            warn!("request_elock_state failed: {e:#}");
                        } else {
                            info!("requested encrypted elock state");
                        }
                    }
                    DaemonCommand::Quit => {
                        if let Some(am) = active.take() {
                            let _ = am.stop_tx.send(true);
                            let _ = am.handle.await;
                        }
                        break LoopExit::Quit;
                    }
                }
            }
        }
    };

    if let Some(am) = active.take() {
        let _ = am.stop_tx.send(true);
        tokio::spawn(async move {
            let _ = am.handle.await;
        });
    }

    drop(sender_tx);
    let _ = send_loop.await;
    hb_loop.abort();
    let _ = hb_loop.await;
    Ok(exit)
}

struct ActiveMonitor {
    stop_tx: tokio::sync::watch::Sender<bool>,
    handle: tokio::task::JoinHandle<Result<()>>,
    #[allow(dead_code)]
    media_dir: String,
}

// `pump_recv` was inlined into `connect_and_pump`'s select! loop so we can
// multiplex inbound WSS messages with stdin commands.

/// Pending monitor sessions keyed by seqNo so the receive task can wake them up
/// when the base responds with the SDP we need. Also routes inbound `kick`
/// notices for the same seqNo so we can detect monitor-end / disconnect.
static MONITOR_PENDING: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<i64, tokio::sync::mpsc::Sender<KickEnvelopeForward>>>,
> = std::sync::OnceLock::new();

#[derive(Debug)]
struct KickEnvelopeForward {
    json: String,
    sdp: Option<String>,
}

fn pending_monitors()
    -> &'static std::sync::Mutex<std::collections::HashMap<i64, tokio::sync::mpsc::Sender<KickEnvelopeForward>>>
{
    MONITOR_PENDING.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}


fn build_rtp_config(
    media: &viana_protocol::sdp::MediaSection, 
    label: &'static str,
    client_no : u8,
    payload_type: u8,
    base_ip: &str,
    base_ip_addr: IpAddr, 
    duration: Duration,  
) -> anyhow::Result<RtpConfig> {
    let pairing_id = media
        .pairing_id
        .ok_or_else(|| anyhow::anyhow!("no {label} pairing id"))?;
    let xor_data = media
        .xor_data
        .ok_or_else(|| anyhow::anyhow!("no {label} xorData"))?;
    let auth_a = media
        .xor_auth_a
        .ok_or_else(|| anyhow::anyhow!("no {label} xorAuthA"))?;
    let auth_b = media
        .xor_auth_b
        .ok_or_else(|| anyhow::anyhow!("no {label} xorAuthB"))?;

    info!(
        base_ip = %base_ip,
        base_port = media.port,
        client_no = client_no,
        xor = %hex::encode(xor_data),
        pairing_id,
        "got {label} SDP keys for monitor"
    );

    let config = RtpConfig {
        label,
        client_no,
        xor_data,
        auth_a,
        auth_b,
        duration,
        base_ip: base_ip_addr,
        base_port: media.port,
        payload_type,
        pairing_id,
    };

    Ok(config)
}

fn make_rtp_configs(
    base_sdp: &viana_protocol::sdp::Sdp ,
    base_ip: &str,
    base_ip_addr: IpAddr,
    client_no : u8,
    duration: Duration,
) -> anyhow::Result<HashMap<&'static str, RtpConfig>> {
    let base_audio = base_sdp
        .audio()
        .ok_or_else(|| anyhow::anyhow!("no audio media"))?;
    let base_video = base_sdp
        .video()
        .ok_or_else(|| anyhow::anyhow!("no video media"))?;

    let audio_config = build_rtp_config(
        base_audio,
        "audio",
        client_no,
        8, // PCMA
        base_ip,
        base_ip_addr,
        duration,
    )?;

    let video_config = build_rtp_config(
        base_video,
        "video",
        client_no,
        97, // dynamic H.264
        base_ip,
        base_ip_addr,
        duration,
    )?;

    Ok(HashMap::from([
        ("audio", audio_config),
        ("video", video_config),
    ]))
}

async fn bind_even_udp(client_ip: &str, label: &str) -> Result<(Arc<tokio::net::UdpSocket>, u16)> {
    let mut rejected = Vec::new();
    for _ in 0..256 {
        let sock = tokio::net::UdpSocket::bind(format!("{client_ip}:0"))
            .await
            .with_context(|| format!("{label} bind"))?;
        let port = sock.local_addr()?.port();
        if port % 2 == 0 {
            drop(rejected);
            return Ok((Arc::new(sock), port));
        }
        rejected.push(sock);
    }
    anyhow::bail!("failed to bind an even UDP port for {label}")
}

fn increment_mac(mac: &str) -> Option<String> {
    let hex_only: String = mac.chars().filter(|c| *c != ':' && *c != '-').collect();
    if hex_only.len() != 12 || !hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 6];
    for i in 0..6 {
        bytes[i] = u8::from_str_radix(&hex_only[i * 2..i * 2 + 2], 16).ok()?;
    }
    for b in bytes.iter_mut().rev() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// Drive one monitor session end-to-end: bind UDP sockets, send the kick,
/// wait for the base's SDP response, receive media, save artifacts, send
/// disconnect.
async fn run_monitor(
    sender_tx: tokio::sync::mpsc::Sender<String>,
    base_viana_id: String,
    cfg: MonitorConfig,
    session: &SessionConfig,
    identity_loaded: &DaemonIdentity,
    media_hub: Arc<media_hub::MediaHub>,
) -> Result<()> {
    info!(
        client_ip = %cfg.client_ip,
        media_dir = %cfg.media_dir.display(),
        door = cfg.door_no,
        duration_s = cfg.duration.as_secs(),
        "monitor session starting"
    );

    // Bind UDP sockets (kernel auto-assigns ports). Bind to client_ip from cfg to overcome 
    // multi-NIC routing oddities.
    //per RTP spec these should be on even numbers (the odd # 1 off should be a management port but doesn't seem used)
    let (audio_sock, audio_port) = bind_even_udp(&cfg.client_ip, "audio").await?;
    let (video_sock, video_port) = bind_even_udp(&cfg.client_ip, "video").await?;
    info!(audio_port, video_port, "monitor binding RTP sockets");

    let phone_sdp = viana_protocol::sdp::build_phone_offer(&cfg.client_ip, audio_port, video_port);
    info!(phone_sdp,"monitor - sending sdp");

    let (resp_tx, mut resp_rx) = tokio::sync::mpsc::channel::<KickEnvelopeForward>(16);

    let (xml, monitor_seq_no) = kick::build_monitor_connect_kick(&base_viana_id, cfg.door_no, &phone_sdp, 2);
    pending_monitors()
        .lock()
        .unwrap()
        .insert(monitor_seq_no, resp_tx);

    sender_tx.send(xml).await.map_err(|e| anyhow::anyhow!("send connect: {e}"))?;

    // Wait for the base's response — typically ~100ms, though some models
    // (e.g. VL-MWH710) can take ~6s when a heartbeat overlaps.
    let base_response = match tokio::time::timeout(cfg.connect_timeout, resp_rx.recv()).await {
        Ok(Some(resp)) => resp,
        Ok(None) => {
            pending_monitors().lock().unwrap().remove(&seq_no);
            return Err(anyhow::anyhow!("monitor response channel closed"));
        }
        Err(_) => {
            pending_monitors().lock().unwrap().remove(&seq_no);
            return Err(anyhow::anyhow!(
                "monitor response timeout after {}s",
                cfg.connect_timeout.as_secs()
            ));
        }
    };

    info!("SDP kick - response XML: {:#?}", base_response);
    

    let resp_json: serde_json::Value = serde_json::from_str(&base_response.json)
        .context("parse base connect response JSON")?;
    let result = resp_json
        .get("result")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let reason = resp_json.get("reason").and_then(|v| v.as_i64()).unwrap_or(-1);
    info!(result, reason, "media base connect response");

    if !result {
        error!("base rejected monitor connect — JSON: {}", base_response.json);
        // best-effort cleanup: remove our pending entry.
        pending_monitors().lock().unwrap().remove(&monitor_seq_no);
        return Err(anyhow::anyhow!("base rejected connect, reason={reason}"));
    }

    let base_sdp_text = base_response
        .sdp
        .ok_or_else(|| anyhow::anyhow!("base did not include SDP in connect response"))?;
    let base_sdp = viana_protocol::sdp::parse(&base_sdp_text)
        .context("parse base SDP")?;
    let base_ip = base_sdp
        .connection_ip
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("base SDP missing c=IP"))?;
    let base_ip_addr: std::net::IpAddr = base_ip.parse().context("parse base ip")?;

    // Usage:
    let rtp_configs: HashMap<&'static str, RtpConfig> =
        make_rtp_configs(&base_sdp, base_ip, base_ip_addr,cfg.client_no, cfg.duration)?;

    let audio_path = cfg.media_dir.join("audio.bin");
    let video_path = cfg.media_dir.join("video.bin");
    let audio_file = tokio::fs::File::create(&audio_path).await?;
    let video_file = tokio::fs::File::create(&video_path).await?;

    let base_audio_addr = std::net::SocketAddr::new(base_ip_addr, rtp_configs["audio"].base_port);
    let audio_ssrc = rtp_configs["audio"].pairing_id.clone();

    let cc_xml = kick::build_get_call_info_kick(&base_viana_id, &cfg.client_ip, video_port);
    let relay_outcome = sender_tx.send(cc_xml).await?;
    info!("cc xml {:#?}", relay_outcome);

    // Register outbound audio context BEFORE spawning the mixer so
    // POST /control/answer requests that race in immediately can find
    // the socket. The mixer task pulls this Arc each tick.
    {
        let mut st = media_hub.state.lock().await;
        st.outbound = Some(Arc::new(media_hub::OutboundAudio {
            sock: audio_sock.clone(),
            base_audio_addr,
            payload_type: 8,
            ssrc: audio_ssrc.clone(),
            xor_data: rtp_configs["audio"].xor_data,
        }));
    }

    let mixer_hub = media_hub.clone();
    let mixer_stop = cfg.stop.clone();
    let mixer_handle = tokio::spawn(async move {
        run_outbound_mixer(mixer_hub, mixer_stop, audio_ssrc).await;
    });


    let base_cgi_ip: std::net::Ipv4Addr = match base_ip_addr {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => {
            anyhow::bail!("expected IPv4 base address for local CGI, got {v6}")
        }
    };
    let devm = DevmClient::new(
        base_cgi_ip,
        identity_loaded.synthetic_mac.clone(),
        identity_loaded.disp_id.clone(),
    )?;


    let (mut video_receiver, _video_state_rx) = RtpReceiver::new(
        rtp_configs["video"].clone(),
        video_sock.clone(),
        video_file,
        cfg.stop.clone(),
        VideoConsumer::new(media_hub.video_in_tx.clone()),
    );

    let (mut audio_receiver, mut audio_state_rx) = RtpReceiver::new(
        rtp_configs["audio"].clone(),
        audio_sock.clone(),
        audio_file,
        cfg.stop.clone(),
        AudioConsumer::new(media_hub.audio_in_tx.clone()),
    );

    info!(
        "Media Monitor Port Info\n  Local:  Video: {} Audio: {}\n  Remote: Video: {} Audio: {}",
        video_port,
        audio_port,
        rtp_configs["video"].base_port,
        rtp_configs["audio"].base_port,
    );


    let recv_audio = tokio::spawn(async move {
      //  cgiKeepAlive.send(1001, Value::from(video_port)).await?;

        audio_receiver.run().await
    });


    let ka_audio_state_rx = audio_state_rx.clone();
    let ka_sender = sender_tx.clone();
    let ka_base_viana_id = base_viana_id.clone();

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(60 *1000));
        loop {
            if *ka_audio_state_rx.borrow() == StreamState::Stopped {
                return;
            }
            let ka_kick_xml = kick::build_keep_alive_kick(&ka_base_viana_id);
            let _ka_kick_outcome = ka_sender.send(ka_kick_xml).await;
            tick.tick().await;

        } 
    });


    let recv_video = tokio::spawn(async move {
        let _ = audio_state_rx
            .wait_for(|state| matches!(state, StreamState::Active | StreamState::Stopped))
            .await;

        // Optional: if video stopped without ever becoming active, skip audio
        if *audio_state_rx.borrow() == StreamState::Stopped {
            return Ok(0);
        }

        video_receiver.run().await
    });


    let (a, v) = tokio::join!(recv_audio, recv_video);
    // Mixer task observes cfg.stop too; just wait for it to wind down.
    // let _ = mixer_handle.await;
    let audio_count = a.unwrap_or(Ok(0)).unwrap_or(0);
    let video_count = v.unwrap_or(Ok(0)).unwrap_or(0);
    info!(
        audio_packets = audio_count,
        video_packets = video_count,
        audio_path = %audio_path.display(),
        video_path = %video_path.display(),
        "monitor - session media saved"
    );

    // Send disconnect.

    let dc_xml = kick::build_disconnect_kick(&base_viana_id);
    let _ = sender_tx.send(dc_xml).await;
    info!("monitor - sent disconnect");
    pending_monitors().lock().unwrap().remove(&monitor_seq_no);
    Ok(())
}

/// Handles decoded media payloads produced from decrypted RTP packets.
pub trait MediaConsumer: Send {
    fn on_payload(&mut self, payload: &[u8]);
}

/// Decodes PCMA (A-law) audio payloads and broadcasts PCM samples.
pub struct AudioConsumer {
    pcm_tx: broadcast::Sender<Arc<Vec<i16>>>,
}

impl AudioConsumer {
    pub fn new(pcm_tx: broadcast::Sender<Arc<Vec<i16>>>) -> Self {
        Self { pcm_tx }
    }
}

impl MediaConsumer for AudioConsumer {
    fn on_payload(&mut self, payload: &[u8]) {
        // PCMA decode → PCM samples. One a-law byte per
        // sample; payload should be ~160 bytes per 20ms.
        let pcm = viana_media::pcma::decode(payload);
        let _ = self.pcm_tx.send(Arc::new(pcm));
    }
}

/// Depacketizes RFC 6184 H.264 payloads and broadcasts Annex-B NAL units.
pub struct VideoConsumer {
    h264_tx: broadcast::Sender<Arc<Vec<u8>>>,
    depacketizer: viana_media::h264::H264Depacketizer,
}

impl VideoConsumer {
    pub fn new(h264_tx: broadcast::Sender<Arc<Vec<u8>>>) -> Self {
        Self {
            h264_tx,
            depacketizer: viana_media::h264::H264Depacketizer::new(),
        }
    }
}

impl MediaConsumer for VideoConsumer {
    fn on_payload(&mut self, payload: &[u8]) {
        // RFC 6184 depacketize: payload may be a complete NALU, a STAP-A
        // aggregation, or one FU-A fragment. Output is zero or more
        // Annex-B-prefixed NAL units that ffmpeg can decode directly.
        for nalu in self.depacketizer.push(payload) {
            let _ = self.h264_tx.send(Arc::new(nalu));
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RtpConfig {
    pub label: &'static str,
    pub client_no : u8,
    pub xor_data: [u8; 8],
    pub auth_a: [u8; 8],
    pub auth_b: [u8; 8],
    pub duration: Duration,
    pub base_ip: std::net::IpAddr,
    pub base_port: u16,
    pub payload_type: u8,
    pub pairing_id: u32,
}

/// Bind a UDP socket and read RTP packets for `duration`. Each packet has the
/// XOR transform applied to bytes [12..] using `xor_data`. Output is the
/// concatenation of (4-byte BE length) || (full decrypted UDP payload) so
/// downstream tools can re-frame.
///
/// Critically: the base will NOT start streaming until we send it a "hole
/// punch" RTP keepalive on the same socket, even though SDP advertises
/// `a=sendonly`. The legitimate Galaxy app does this every ~500ms and the
/// base responds with the actual media:
/// every monitor flow opens with one 12-byte phone→base RTP-header-only
/// packet, then thousands of base→phone media packets follow.


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    Piercing,
    Challenging,
    Active,
    Stopped,
}

pub struct RtpReceiver<C: MediaConsumer> {
    config: RtpConfig,
    sock: Arc<tokio::net::UdpSocket>,
    out: tokio::fs::File,
    state: StreamState,
    state_tx: tokio::sync::watch::Sender<StreamState>,
    stop: tokio::sync::watch::Receiver<bool>,
    consumer: C,
    media_count: u64,
    challenge_count: u64,
    keepalive_count: u64,
}

impl<C: MediaConsumer> RtpReceiver<C> {
    pub fn new(
        config: RtpConfig,
        sock: Arc<tokio::net::UdpSocket>,
        out: tokio::fs::File,
        stop: tokio::sync::watch::Receiver<bool>,
        consumer: C,
    ) -> (Self, tokio::sync::watch::Receiver<StreamState>) {
        let initial_state = StreamState::Piercing;
        let (state_tx, state_rx) = tokio::sync::watch::channel(initial_state);

        let receiver = Self {
            config,
            sock,
            out,
            state: initial_state,
            state_tx,
            stop,
            consumer,
            media_count : 0,
            challenge_count: 0,
            keepalive_count: 0,
        };

        (receiver, state_rx)
    }

    fn set_state(&mut self, new_state: StreamState) {
        if self.state != new_state {
            self.state = new_state;
            let _ = self.state_tx.send(new_state);
        }
    }

    fn build_rtp_payload(client_no: u8, payload_type: u8, ssrc: [u8; 4]) -> [u8; 12] {
        assert!((1..=9).contains(&client_no), "client_no must be between 1 and 9, got {client_no}");
        [
            (0x40 + client_no), payload_type,
            0x00, 0x00,             // seq = 0
            0x00, 0x00, 0x00, 0x00, // timestamp = 0
            ssrc[0], ssrc[1], ssrc[2], ssrc[3],
        ]
    }

    pub async fn run(&mut self) -> Result<u64> {
        use tokio::io::AsyncWriteExt;

        let base_addr = std::net::SocketAddr::new(self.config.base_ip, self.config.base_port);
        let pairing_id : u32 = self.config.pairing_id;
        let keepalive = Self::build_rtp_payload(self.config.client_no, self.config.payload_type, pairing_id.to_be_bytes());
        info!(
            packet = ?format_args!("{:02x?}", keepalive),
            label = self.config.label,
            "made keepalive"
        );

        if let Err(e) = self.sock.send_to(&keepalive, base_addr).await {
            warn!(label = self.config.label, ?e, "initial keepalive send failed");
        }

        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + self.config.duration;
        let mut keepalive_tick = tokio::time::interval(Duration::from_millis(500));
        keepalive_tick.tick().await;

        if *self.stop.borrow() {
            self.set_state(StreamState::Stopped);
            return Ok(0);
        }

        info!(
            payload_type = self.config.payload_type,
            base_port = self.config.base_port,
            "receive rtp loop"
        );

        loop {
            let remaining = match deadline.checked_duration_since(tokio::time::Instant::now()) {
                Some(d) => d,
                None => break,
            };

            tokio::select! {
                _ = keepalive_tick.tick() => {
                    let _ = self.sock.send_to(&keepalive, base_addr).await;
                    self.keepalive_count += 1;

                    if  (self.challenge_count == 0) && (self.keepalive_count % 10 == 0) {
                        info!(self.config.label,self.keepalive_count, "still trying ");
                    }
                    }
                res = self.stop.changed() => {
                    if res.is_err() || *self.stop.borrow() {
                        info!(label = self.config.label, "stop signal received");
                        break;
                    }
                }
                recv = tokio::time::timeout(remaining, self.sock.recv_from(&mut buf)) => {
                    let (n, src) = match recv {
                        Ok(Ok((n, src))) => (n, src),
                        Ok(Err(e)) => {
                            warn!(?e, label = self.config.label, "recv_from error");
                            break;
                        }
                        Err(_) => break,
                    };
                    let wire = &buf[..n];

                    // Challenge packets identified BEFORE XOR-decrypt because the
                    // X bit lives in byte 0 (offset < 12, untouched by the XOR).
                    if viana_media::challenge::is_challenge(wire) {
                        self.handle_challenge(wire, base_addr, src).await;
                        continue;
                    }

                    self.handle_media(wire, src).await?;
                }
            }
        }

        self.set_state(StreamState::Stopped);
        self.out.flush().await?;
        info!(
            label = self.config.label,
            self.challenge_count,
            self.media_count,
            "rtp loop done"
        );
        Ok(self.media_count)
    }

    async fn handle_challenge(
        &mut self,
        wire: &[u8],
        base_addr: std::net::SocketAddr,
        src: std::net::SocketAddr,
    ) {
        self.set_state(StreamState::Challenging);
        let response = viana_media::challenge::build_response(
            self.config.client_no,
            wire,
            self.config.auth_a,
            self.config.auth_b,
        );
        if let Err(e) = self.sock.send_to(&response, base_addr).await {
            warn!(label = self.config.label, ?e, "challenge response send failed");
        }
        self.challenge_count += 1;
        self.set_state(StreamState::Active);
        if self.challenge_count == 1 {
            info!(label = self.config.label, %src, self.keepalive_count, "responded to first challenge");
        }
    }

    async fn handle_media(
        &mut self,
        wire: &[u8],
        src: std::net::SocketAddr,
    ) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let mut pkt = wire.to_vec();
        viana_media::xor::unwrap_in_place(&mut pkt, self.config.xor_data, 12);
        let len = (pkt.len() as u32).to_be_bytes();
        self.out.write_all(&len).await?;
        self.out.write_all(&pkt).await?;

        if let Some(payload_off) = viana_media::rtp::payload_offset(&pkt) {
            self.consumer.on_payload(&pkt[payload_off..]);
        }

        self.media_count += 1;
        if self.media_count == 1 {
            info!(
                label = self.config.label,
                %src,
                n = wire.len(),
                "first MEDIA packet"
            );
        }
        Ok(())
    }
}


/// 20 ms outbound RTP mixer. Runs while monitor session is alive.
/// Each tick: pull SAMPLES_PER_FRAME samples from each active talker's
/// buffer (silence-pad if starved), sum with 1/sqrt(N) attenuation,
/// soft-clip, encode to PCMA, frame as RTP, XOR-encrypt, send to base.
///
/// Idle talker reaping is also done here so we don't need a separate task.
/// Stops when `stop` flips true or the channel closes.
async fn run_outbound_mixer(
    media_hub: Arc<media_hub::MediaHub>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    ssrc: u32,
) {
    use std::time::Instant;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sender = viana_media::rtp::RtpSender::new(8, ssrc);
    let idle_timeout = Duration::from_millis(media_hub::TALKER_IDLE_TIMEOUT_MS);

    info!("outbound mixer started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            res = stop.changed() => {
                if res.is_err() || *stop.borrow() {
                    break;
                }
            }
        }

        let outbound: Option<Arc<media_hub::OutboundAudio>>;
        let mixed: Option<Vec<i16>>;

        {
            let mut st = media_hub.state.lock().await;
            outbound = st.outbound.clone();
            if outbound.is_none() {
                // No outbound socket yet (or session ended) — keep
                // ticking but emit nothing.
                continue;
            }

            // Reap idle talkers first so we don't mix from corpses.
            let now = Instant::now();
            let stale: Vec<uuid::Uuid> = st
                .talkers
                .iter()
                .filter_map(|(id, t)| {
                    if now.duration_since(t.last_chunk_at) > idle_timeout {
                        Some(*id)
                    } else {
                        None
                    }
                })
                .collect();
            for id in stale {
                if let Some(t) = st.talkers.remove(&id) {
                    info!(source = %t.source, "talker idle-released");
                    let _ = event_bus().map(|b| {
                        b.send(serde_json::json!({
                            "event": "talker.left",
                            "source": t.source,
                            "reason": "idle",
                            "talker_count": st.talkers.len(),
                        }))
                    });
                }
            }

            if st.talkers.is_empty() {
                // Nothing to mix this tick. Update phase to Preview if
                // we just transitioned out of Talking.
                if media_hub.phase() == media_hub::MonitorPhase::Talking {
                    media_hub.set_phase(media_hub::MonitorPhase::Preview);
                }
                mixed = None;
            } else {
                if media_hub.phase() == media_hub::MonitorPhase::Preview {
                    media_hub.set_phase(media_hub::MonitorPhase::Talking);
                }
                let n = st.talkers.len() as f32;
                // 1/sqrt(N) keeps perceived loudness roughly constant
                // as talkers join/leave.
                let atten = 1.0 / n.sqrt();
                let mut sum = vec![0i32; media_hub::SAMPLES_PER_FRAME];
                for talker in st.talkers.values_mut() {
                    for slot in sum.iter_mut() {
                        let s = talker.buffer.pop_front().unwrap_or(0);
                        *slot += s as i32;
                    }
                }
                let frame: Vec<i16> = sum
                    .into_iter()
                    .map(|v| {
                        let scaled = (v as f32 * atten).round() as i32;
                        scaled.clamp(-32768, 32767) as i16
                    })
                    .collect();
                mixed = Some(frame);
            }
        }

        let Some(out_ctx) = outbound else { continue };
        let Some(samples) = mixed else { continue };

        let pcma = viana_media::pcma::encode(&samples);
        let mut packet = sender.build(&pcma, media_hub::SAMPLES_PER_FRAME as u32);
        viana_media::xor::unwrap_in_place(&mut packet, out_ctx.xor_data, 12);
        if let Err(e) = out_ctx.sock.send_to(&packet, out_ctx.base_audio_addr).await {
            warn!("outbound mixer send failed: {e}");
        }
    }
    info!("outbound mixer stopped");
}



#[derive(Debug)]
struct RingState {
    active: bool,
    device_name: Option<String>,
    device_no: Option<i64>,
    ring_counter: Option<i64>,
    smartp_no: Option<i64>,
}

/// Pull doorbell-ring info out of a `notifyState` JSON payload. Returns None
/// if the payload isn't a notifyState. When it IS a notifyState but no active
/// ring exists, returns `Some(RingState { active: false, .. })` so the caller
/// can emit a "ring stopped" event.
fn detect_ring(json: &str) -> Option<RingState> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    if v.get("request")?.as_str()? != "notifyState" {
        return None;
    }
    let arr = v.get("attr")?.get("callStateArray")?.as_array()?;
    let active_call = arr.iter().find_map(|cs| {
        let main = cs.get("mainCall")?;
        let is_ringing = main.get("isRingSetting")?.as_bool().unwrap_or(false);
        if !is_ringing {
            return None;
        }
        Some((cs, main))
    });
    if let Some((cs, main)) = active_call {
        Some(RingState {
            active: true,
            device_name: main
                .get("deviceName")
                .and_then(|x| x.as_str())
                .map(str::to_owned),
            device_no: main.get("deviceNo").and_then(|x| x.as_i64()),
            ring_counter: main.get("ringCounter").and_then(|x| x.as_i64()),
            smartp_no: cs.get("smartPNo").and_then(|x| x.as_i64()),
        })
    } else {
        Some(RingState {
            active: false,
            device_name: None,
            device_no: None,
            ring_counter: None,
            smartp_no: None,
        })
    }
}

/// Extract a plausible base `viana_id` from an inbound base→bridge kick notice
/// so bases whose CGI 108 response omitted `vianaID` can still self-heal on
/// the first inbound notice (such as a doorbell ring).
fn extract_learned_base_viana_id(parsed: &kick::KickEnvelope) -> Option<&str> {
    if !matches!(parsed.root, kick::Root::Notice) || !matches!(parsed.command, kick::Command::Kick)
    {
        return None;
    }
    let id = parsed.devices.first()?.trim();
    if id.len() >= 8 && id.bytes().all(|b| b.is_ascii_digit()) {
        Some(id)
    } else {
        None
    }
}

async fn handle_kick_text(
    session: &SessionConfig,
    text: &str,
    direction: &str,
    sender_tx: &tokio::sync::mpsc::Sender<String>,
    cmd_tx_self: &tokio::sync::mpsc::Sender<DaemonCommand>,
    monitor_already_active: bool,
    elock_session: &Arc<tokio::sync::Mutex<ElockSecureSession>>,
) {
    let ts = chrono_compat_timestamp();
    let parsed = match kick::from_xml(text) {
        Ok(env) => env,
        Err(e) => {
            warn!("kick XML parse error: {e}; raw: {text}");
            return;
        }
    };

    // Passive WSS fallback: if `base.viana_id` was empty (CGI 108 omitted it),
    // learn the 16-digit ID from the first inbound base notice and persist it
    // before auto-firing any monitor session on this same ring.
    if session.current_base_viana_id().trim().is_empty() {
        if let Some(learned) = extract_learned_base_viana_id(&parsed) {
            let learned_str = learned.to_string();
            {
                let mut slot = session.base_viana_id.write().unwrap();
                *slot = learned_str.clone();
            }
            info!(
                viana_id = %learned_str,
                "learned base.viana_id passively from inbound WSS notice"
            );
            {
                let mut guard = session.cfg_shared.lock().await;
                if let Some(b) = guard.base.as_mut() {
                    b.viana_id = learned_str.clone();
                }
                if let Err(e) = guard.save(&session.config_path) {
                    warn!(err = %e, "could not persist learned base.viana_id to config.toml");
                } else {
                    info!(viana_id = %learned_str, "persisted learned base.viana_id to config.toml");
                }
            }
            emit_value(serde_json::json!({
                "ts": ts.clone(),
                "event": "base.viana_id_learned",
                "viana_id": learned_str,
            }));
        }
    }

    debug!("raw kick text: {:#?}", text);

    // Auto-ack inbound base→bridge kick notices. Empirically the legitimate
    // app does this: every `<notice><command>kick><kickId=N>...</notice>` it
    // receives, it replies with `<request><command>kick><kickId=N> status:0`.
    // The server-supplied kickId on the notice is what we echo verbatim.
    if matches!(parsed.root, kick::Root::Notice)
        && matches!(parsed.command, kick::Command::Kick)
        && !parsed.devices.is_empty()
    {
        let ack = kick::build_kick_status_ack(parsed.kick_id, &parsed.devices[0]);
        if let Err(e) = sender_tx.send(ack).await {
            debug!("kick ack send: {e}");
        }
    }

    // Try to detect a doorbell ring in the inbound JSON. Real doorbell rings
    // arrive as `<notice><command>kick>` with JSON `{"request":"notifyState",
    // "attr":{"callStateArray":[{"mainCall":{"deviceName":"door","isRingSetting":
    // true,"ringCounter":N}, …}]}}`.
    if let Some(json) = parsed.json() {
        if let Some(ring) = detect_ring(json) {
            emit_value(serde_json::json!({
                "ts": ts.clone(),
                "event": "doorphone.ring",
                "active": ring.active,
                "device_name": ring.device_name,
                "device_no": ring.device_no,
                "ring_counter": ring.ring_counter,
                "smartp_no": ring.smartp_no,
            }));

            if session.answer_ring == true {
                // Auto-fire monitor session on ring start (preview mode) so live
                // video/audio is ready without user action. If monitor is already
                // active, no-op.
                if ring.active && !monitor_already_active {
                    let cmd = DaemonCommand::StartMonitor {
                        media_dir: session.ring_media_dir.clone(),
                        door_no: ring.device_no.map(|n| n as u32),
                        duration_secs: Some(0), // 0 = until stop / idle teardown
                    };
                    if let Err(e) = cmd_tx_self.try_send(cmd) {
                        warn!("auto-monitor StartMonitor send failed: {e}");
                    } else {
                        info!("ring detected → auto-fired monitor session");
                    }
                }
            }
        }

        // Parse the JSON payload and route ENCsequence / ENCdata directly to
        // the elock TLS session before normal kick handling.
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(json) {
            let cmd_kind = v
                .get("response")
                .or_else(|| v.get("request"))
                .and_then(|x| x.as_str());
            let response_kind = v.get("response").and_then(|x| x.as_str());
            let seq_no = v.get("seqNo").and_then(|x| x.as_i64());

            if matches!(cmd_kind, Some("ENCsequence" | "ENCdata")) {
                info!(cmd = ?cmd_kind, seq_no = ?seq_no, "routing elock frame to ElockSecureSession");
                let elock_res = elock_session
                    .lock()
                    .await
                    .handle_inbound_json(&v, sender_tx)
                    .await;
                match elock_res {
                    Ok(Some(DecryptedElockMessage::ElockState(state))) => {
                        info!(?state, "elock state decrypted");
                        emit_value(serde_json::json!({
                            "ts": ts.clone(),
                            "event": "elock.state",
                            "seq_no": state.seq_no,
                            "result": state.result,
                            "elock_num": state.attr.elock_state.elock_num,
                            "states": state.attr.elock_state.elock_state_array.iter().map(|s| {
                                serde_json::json!({
                                    "on_off_state": s.on_off_state,
                                    "lock_alarm_state": s.lock_alarm_state,
                                    "lock_alarm_seq_no": s.lock_alarm_seq_no,
                                })
                            }).collect::<Vec<_>>(),
                        }));
                    }
                    Ok(Some(DecryptedElockMessage::ElockControl(ctrl))) => {
                        info!(?ctrl, "elock control decrypted");
                        emit_value(serde_json::json!({
                            "ts": ts.clone(),
                            "event": "elock.control",
                            "seq_no": ctrl.seq_no,
                            "result": ctrl.result,
                            "reason": ctrl.reason,
                        }));
                    }
                    Ok(Some(DecryptedElockMessage::Unknown(val))) => {
                        info!(?val, "elock unknown decrypted message");
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!("elock handle_inbound_json error: {e:#}");
                    }
                }
                return;
            }

            debug!("Kick Handler Evaluated {:#?}", response_kind);
            if matches!(response_kind, Some("connect")) {
                if let Some(seq_no) = seq_no {
                    let sender = pending_monitors().lock().unwrap().remove(&seq_no);
                    if let Some(tx) = sender {
                        let sdp = parsed.sdp().map(str::to_owned);
                        let _ = tx
                            .send(KickEnvelopeForward {
                                json: json.to_string(),
                                sdp,
                            })
                            .await;
                    }
                }
            }

            if matches!(response_kind, Some("getState")) {
                kick::seed_kick_id(parsed.kick_id);
                info!(kick_id = %format!("{:08X}", parsed.kick_id), "seeded kickId from getState");
            }

            // Still let getState / notifyState drive sslReset / reqState in the elock session.
            if matches!(cmd_kind, Some("getState" | "notifyState")) {
                if let Err(e) = elock_session
                    .lock()
                    .await
                    .handle_inbound_json(&v, sender_tx)
                    .await
                {
                    warn!("elock handle_inbound_json error: {e:#}");
                }
            }
        }
    }

    let event = kick::KickEvent {
        ts,
        direction,
        raw_xml: text,
        parsed: kick::ParsedKick {
            root: match parsed.root {
                kick::Root::Request => "request",
                kick::Root::Notice => "notice",
            },
            command: match parsed.command {
                kick::Command::Auth => "auth",
                kick::Command::KickTerminal => "kickTerminal",
                kick::Command::KickServer => "kickServer",
                kick::Command::Kick => "kick",
                kick::Command::Reconnect => "reconnect",
                kick::Command::Disconnect => "disconnect",
                kick::Command::Unknown => "unknown",
            },
            kick_id_hex: format!("{:08x}", parsed.kick_id),
            kind: parsed.kind,
            devices: parsed.devices.iter().map(String::as_str).collect(),
            json: parsed.json(),
            sdp: parsed.sdp(),
            other_param_keys: parsed
                .params
                .iter()
                .filter_map(|p| match p {
                    kick::Param::Other { key, .. } => Some(key.clone()),
                    _ => None,
                })
                .collect(),
        },
    };

    match serde_json::to_value(&event) {
        Ok(value) => emit_value(value),
        Err(e) => warn!("event serialize: {e}"),
    }
}

/// Avoid pulling in chrono — emit ISO-ish UTC manually using the system clock.
fn chrono_compat_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let millis = now.subsec_millis();
    let (y, mon, d, h, m, s) = ymd_hms_from_unix(secs);
    format!("{y:04}-{mon:02}-{d:02}T{h:02}:{m:02}:{s:02}.{millis:03}Z")
}

/// Cheap UTC breakdown from a unix timestamp. Good enough for log lines; not
/// for anything that needs leap-second correctness.
fn ymd_hms_from_unix(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let s_of_day = (secs % 86400) as u32;
    let h = s_of_day / 3600;
    let m = (s_of_day % 3600) / 60;
    let s = s_of_day % 60;

    // Civil-from-days, Howard Hinnant's algorithm (public domain).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = (y + if mon <= 2 { 1 } else { 0 }) as i32;
    (y, mon, d, h, m, s)
}

/// Tiny extension: non-blocking peek for ctrl-c without awaiting.
trait NowOrNever {
    fn now_or_never_ok(self) -> bool;
}

impl<F: std::future::Future<Output = std::io::Result<()>>> NowOrNever for F {
    fn now_or_never_ok(self) -> bool {
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};
        let mut fut = pin!(self);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(&waker);
        matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())))
    }
}

#[cfg(test)]
mod tests {
    use super::{config, detect_ring, extract_learned_base_viana_id};
    use viana_protocol::kick;

    const FIXTURE_RING_ACTIVE: &str = r#"{"request":"notifyState","attr":{"callStateArray":[{"smartPNo":1,"mainCall":{"deviceName":"door","deviceNo":1,"isRingSetting":true,"ringCounter":1}}]}}"#;

    /// notifyState after the ring stopped — `callStateArray` exists but no
    /// entry has `mainCall.isRingSetting = true`.
    const FIXTURE_NO_RING: &str = r#"{"request":"notifyState","attr":{"callStateArray":[{"smartPNo":1,"subCall":{}}]}}"#;

    /// notifyState that is not call-related. detect_ring should return None.
    const FIXTURE_NONCALL_NOTIFY: &str = r#"{"request":"notifyState","attr":{"doorState":{}}}"#;

    #[test]
    fn detects_active_ring() {
        let r = detect_ring(FIXTURE_RING_ACTIVE).expect("notifyState");
        assert!(r.active, "ring should be active");
        assert_eq!(r.device_name.as_deref(), Some("door"));
        assert_eq!(r.device_no, Some(1));
        assert_eq!(r.ring_counter, Some(1));
        assert_eq!(r.smartp_no, Some(1));
    }

    #[test]
    fn returns_none_for_non_notifystate_json() {
        // A getState reply, NOT a notifyState — should be None.
        let r = detect_ring(r#"{"request":"foo","attr":{}}"#);
        assert!(r.is_none());
    }

    #[test]
    fn returns_inactive_for_ring_stopped() {
        // After the ring stops, the next notifyState's callStateArray no
        // longer has a `mainCall` element — only subCalls / smartPNo.
        let r = detect_ring(FIXTURE_NO_RING).expect("notifyState");
        assert!(!r.active, "ring should NOT be active after ring stops");
        assert!(r.device_name.is_none());
    }

    #[test]
    fn returns_none_for_noncall_notifystate() {
        // notifyState messages also fire for non-call events (door state
        // updates, etc.). Those have no callStateArray — detect_ring must
        // return None so the caller doesn't spuriously emit a ring event.
        assert!(detect_ring(FIXTURE_NONCALL_NOTIFY).is_none());
    }

    #[test]
    fn learns_base_viana_id_only_from_inbound_kick_notice() {
        let notice = kick::KickEnvelope {
            root: kick::Root::Notice,
            command: kick::Command::Kick,
            kick_id: 1,
            kind: 1,
            devices: vec!["3016123043287114".to_string()],
            params: vec![],
        };
        assert_eq!(
            extract_learned_base_viana_id(&notice),
            Some("3016123043287114")
        );

        let request = kick::KickEnvelope {
            root: kick::Root::Request,
            ..notice.clone()
        };
        assert_eq!(extract_learned_base_viana_id(&request), None);

        let empty = kick::KickEnvelope {
            devices: vec!["".to_string()],
            ..notice.clone()
        };
        assert_eq!(extract_learned_base_viana_id(&empty), None);

        let non_numeric = kick::KickEnvelope {
            devices: vec!["not-a-viana-id".to_string()],
            ..notice
        };
        assert_eq!(extract_learned_base_viana_id(&non_numeric), None);
    }

    #[test]
    fn monitor_connect_timeout_defaults_to_12s_and_parses_override() {
        let cfg: config::Config = toml::from_str("").expect("empty config");
        assert_eq!(cfg.monitor.connect_timeout_secs, 12);

        let cfg2: config::Config = toml::from_str("[monitor]\nconnect_timeout_secs = 20\n")
            .expect("override config");
        assert_eq!(cfg2.monitor.connect_timeout_secs, 20);
    }

    #[test]
    fn behavior_tgdect_ping_parses_default_off_and_seconds() {
        use std::time::Duration;
        let def: config::Config = toml::from_str("").expect("default config");
        assert_eq!(def.behavior.tgdect_ping, config::TgdectPing::IntervalSecs(60));
        assert_eq!(def.behavior.tgdect_ping.interval(), Some(Duration::from_secs(60)));

        let off: config::Config = toml::from_str("[behavior]\ntgdect_ping = \"off\"\n")
            .expect("off config");
        assert_eq!(off.behavior.tgdect_ping, config::TgdectPing::Off);
        assert_eq!(off.behavior.tgdect_ping.interval(), None);

        let custom: config::Config = toml::from_str("[behavior]\ntgdect_ping = 15\n")
            .expect("custom config");
        assert_eq!(custom.behavior.tgdect_ping, config::TgdectPing::IntervalSecs(15));
        assert_eq!(custom.behavior.tgdect_ping.interval(), Some(Duration::from_secs(15)));
    }

    const TEST_SERVER_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIC9jCCAd6gAwIBAgIUFoxkU8xlEXUuHi590v/3iym0GJAwDQYJKoZIhvcNAQEL\n\
BQAwGzEZMBcGA1UEAwwQMDQ1ODgxODYxNjY1MzYwNDAeFw0yNjEyMzAwODM4MjJa\n\
Fw0yNzEyMzAwODM4MjJaMBsxGTAXBgNVBAMMEDA0NTg4MTg2MTY2NTM2MDQwggEi\n\
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC7rhGFQ72BLjR8mt0QdxvRJspP\n\
BQyxh+ojRoWlZk97Cq9Dj0pjKz7NvNZBF+pm9NYCCG8moCbaW09GApdwF/knttMv\n\
rAtL8S60oONnHZo/8nfXTaE1gsjvnhOMdsN1RUR995v3G4FTmMWHsFxA7zPNOIJi\n\
uLjcBX+CboVL0Gkq5uB59AAglnmUxF5JQRwBObDEBhE5IcOt1Z63ziIzZtdgT1Li\n\
wZUI6HcuH0KBvWk4qIDtvEM93SL5ylSWTUEBZ48EbOcF2SjxH87IQlnuVHubt72H\n\
emtoWTJX9yjEPAejXXLLIBdkdVzrn01gWN1eH1+Fc83H3UqiNnlYsMBZt+aZAgMB\n\
AAGjMjAwMB0GA1UdDgQWBBTrEQ09cI1UqSxEj/oEkqNhqslYbzAPBgNVHRMBAf8E\n\
BTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB4FLqif8J8SaWPvb07vDjNzx+Z3k/I\n\
6PNlZTOVHRzCCi4dXpPlHNDkF0uHQU+9PU6dkqGAw6S7i0sGIAR7ssHuomsyKAFi\n\
RzjAKWIR6vMcl2FSoc8QSaGae3xAXZd6yc7bWNCWSq5tYA1Mp04dvH+kcA85wrUW\n\
l5r/ks/iOH015Mmz6pVR3nq25egMtJ9a0qVZDf/U/heU0ro7A3+k5Y9HsjLbHEwu\n\
ux/CaentZCt0c24JYJuoBYCPWwUOFE0gG5QgY4dPqlRKw9tDnN/6amiv6MoWDOSz\n\
N5AzOE1Tbwzh1MnNCtaG9bx3bbMDO8u65U8HrHIHP9/Iu6N3X1RCSdWb\n\
-----END CERTIFICATE-----\n";

    const TEST_SERVER_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7rhGFQ72BLjR8\n\
mt0QdxvRJspPBQyxh+ojRoWlZk97Cq9Dj0pjKz7NvNZBF+pm9NYCCG8moCbaW09G\n\
ApdwF/knttMvrAtL8S60oONnHZo/8nfXTaE1gsjvnhOMdsN1RUR995v3G4FTmMWH\n\
sFxA7zPNOIJiuLjcBX+CboVL0Gkq5uB59AAglnmUxF5JQRwBObDEBhE5IcOt1Z63\n\
ziIzZtdgT1LiwZUI6HcuH0KBvWk4qIDtvEM93SL5ylSWTUEBZ48EbOcF2SjxH87I\n\
QlnuVHubt72HemtoWTJX9yjEPAejXXLLIBdkdVzrn01gWN1eH1+Fc83H3UqiNnlY\n\
sMBZt+aZAgMBAAECggEAKkRkBr7ARYEJ6gwYgDZK6foR8uTgvHSvGt2tiJf3i27X\n\
FOCG8LmTDdOa7xL7Q8+dCN0sZycHSQLqYgqAX4rOno6SljhpXOOG0MAxJo5oqEEr\n\
ky4VAc+gADL6FRbEIzuD1ti2Y9rqb9DGn63swOT+Jhg1aRVP8KE+W7oXRAE+Rh5Q\n\
VWO4MplisSD5mmJvbm6kfI1Z2AAU+CGKJp4t0HYfZcPZzF9IEBy16CYgHhpneMY7\n\
WqeBd6u9DSsguKc7lK4b5VoAaP5DkTXJhnZx/S9q42ClD40GPb2yWWo4WADgb6r7\n\
aTOYjFKnZRQw47ZcT6EACqvQeJpirsLErXiuTUuxBwKBgQD6HMcw1moxlTzUPWz2\n\
raaCvSP9y8yOG4XGS/sIXh2RBojj6Bjv8ay/JCzuUxeqpdcolo/pKVPbDRnEHMC5\n\
WhObBNffa8jJr2PovC9YvrPqrxLFre2yHcJ3K5j9QGxDgSJyhqtaSrPzpCy70UA8\n\
kY3DRcWk4fiKmLb8XAAByyvIBwKBgQDAGQ+tfOnjnXfLe1Qt6hdq68Rz7V+HqRyG\n\
qfcVc39gJPBNe4dp18gJpfz5UVYqVVpiQUleF6wNqA2qDa7Dr3NfMI6OOSffigDi\n\
Ia+ysuBraUZNMPl4aterGfj3rRsLIAMCwwm3mFWF5w+rV/hgCLBiuwV6v9d1h7d4\n\
Mh1erx70XwKBgQCk8le3cKCmRIrSWhRDdvBKZpyW41HrImGODkvnD9Kl805SJ55S\n\
l+raP+xV3HzOMQL9pJYSKgxAeZpViLTdSHeHk6EemoHX6RCVy43aFCKpkn5p2jPZ\n\
dODsINeLpXIA7ugd6YyWRo/5DXvm/bBEgaWhc6FOBS0Zkm+TbMUgabJc/wKBgD+a\n\
TKGRgVNWuOpLjESjhFtncqU7i+y75nED54ZXtm3b7SCKbPxzcI0ZQ1g9QP1FQ2bS\n\
3PrldZcT9GpAm4O5HMcAqcKXVAdkhwRYSPcu2LVXpuo58++V2JCTSeafjxuw3q5U\n\
a2w5aN+r8Hk36EnLtrMJ3zeUOz9zzyBh322RJ/ubAoGBAIcaA6jL14Qr3Olbvha8\n\
Pj7hNXI5UGLMscoSS/ZrArWba9yRS9HaC0CE5mZeP+aFE5dVdOMuYHnk8hKb80eS\n\
FyZEwRE3I9rfwW4kKzpQaAUlZ7UNpUcvo6an4NVODVLumqRLxS4spWZT4mHK77/3\n\
jIqjRQMiJ2Orr5kQ8YvVOs/B\n\
-----END PRIVATE KEY-----\n";

    #[derive(Default, Debug)]
    struct TestBio {
        inbound: std::collections::VecDeque<u8>,
        outbound: Vec<u8>,
    }

    impl std::io::Read for TestBio {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.inbound.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "would block",
                ));
            }
            let n = self.inbound.len().min(buf.len());
            for (dst, src) in buf[..n].iter_mut().zip(self.inbound.drain(..n)) {
                *dst = src;
            }
            Ok(n)
        }
    }

    impl std::io::Write for TestBio {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.outbound.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn test_b64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn test_b64_decode(input: &str) -> Vec<u8> {
        fn val(c: u8) -> Option<u32> {
            match c {
                b'A'..=b'Z' => Some((c - b'A') as u32),
                b'a'..=b'z' => Some((c - b'a' + 26) as u32),
                b'0'..=b'9' => Some((c - b'0' + 52) as u32),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        }
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
        for chunk in bytes.chunks(4) {
            let a = val(chunk[0]).unwrap();
            let b = val(chunk[1]).unwrap();
            let c = if chunk[2] == b'=' { 0 } else { val(chunk[2]).unwrap() };
            let d = if chunk[3] == b'=' { 0 } else { val(chunk[3]).unwrap() };
            let triple = (a << 18) | (b << 12) | (c << 6) | d;
            out.push(((triple >> 16) & 0xff) as u8);
            if chunk[2] != b'=' {
                out.push(((triple >> 8) & 0xff) as u8);
            }
            if chunk[3] != b'=' {
                out.push((triple & 0xff) as u8);
            }
        }
        out
    }

    fn extract_kick_payload(xml: &str) -> serde_json::Value {
        let env = viana_protocol::kick::parse_kick(xml).expect("valid kick xml");
        serde_json::from_str(env.json().expect("kick json param")).expect("valid kick json")
    }

    async fn establish_test_elock_session(
        tag: &str,
    ) -> (
        viana_protocol::lock::ElockSecureSession,
        native_tls::TlsStream<TestBio>,
        tokio::sync::mpsc::Sender<String>,
        tokio::sync::mpsc::Receiver<String>,
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "viana-ha-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pq_path = dir.join("PQ.key");
        let cert_path = dir.join("alps.pem");
        let local_id = "2834647790134526";
        let base_id = "0458818616653604";

        viana_protocol::lock::ensure_provisioned(local_id, &pq_path, &cert_path)
            .expect("provision test PQ.key/alps.pem");

        let mut session = viana_protocol::lock::ElockSecureSession::new(
            base_id,
            local_id,
            &cert_path,
            &pq_path,
            None,
            true,
        )
        .expect("init ElockSecureSession");

        let server_ident =
            native_tls::Identity::from_pkcs8(TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM)
                .expect("server identity");
        let acceptor = native_tls::TlsAcceptor::builder(server_ident)
            .max_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()
            .expect("build TlsAcceptor");

        let (sender_tx, mut sender_rx) = tokio::sync::mpsc::channel::<String>(16);

        // 1. Trigger handshake via request_elock_state -> ClientHello ENCsequence
        session
            .request_elock_state(&sender_tx)
            .await
            .expect("queue getElockState");
        let xml1 = sender_rx.recv().await.expect("ClientHello kick");
        let json1 = extract_kick_payload(&xml1);
        assert_eq!(json1["request"], "ENCsequence");
        let seq1 = json1["seqNo"].as_i64().unwrap();
        let client_hello = test_b64_decode(json1["attr"]["encriptedData"].as_str().unwrap());

        // 2. Server accepts ClientHello -> ServerHello + Certificate + ServerHelloDone
        let mut bio = TestBio::default();
        bio.inbound.extend(client_hello);
        let mut mid_server = match acceptor.accept(bio) {
            Err(native_tls::HandshakeError::WouldBlock(mid)) => mid,
            other => panic!("expected server WouldBlock, got {other:?}"),
        };
        let server_flight_1 = std::mem::take(&mut mid_server.get_mut().outbound);
        let inbound_1 = serde_json::json!({
            "response": "ENCsequence",
            "result": true,
            "seqNo": seq1,
            "attr": {
                "resInfo": 0,
                "encriptedData": test_b64_encode(&server_flight_1),
            }
        });
        assert!(
            session
                .handle_inbound_json(&inbound_1, &sender_tx)
                .await
                .expect("handle server flight 1")
                .is_none()
        );

        // 3. Client sends ClientKeyExchange + CCS + Finished -> server finishes handshake
        let xml2 = sender_rx.recv().await.expect("client finish kick");
        let json2 = extract_kick_payload(&xml2);
        assert_eq!(json2["request"], "ENCsequence");
        let seq2 = json2["seqNo"].as_i64().unwrap();
        let client_flight_2 = test_b64_decode(json2["attr"]["encriptedData"].as_str().unwrap());
        mid_server.get_mut().inbound.extend(client_flight_2);
        let mut server_stream = mid_server
            .handshake()
            .expect("server handshake should complete");
        let server_flight_2 = std::mem::take(&mut server_stream.get_mut().outbound);

        let inbound_2 = serde_json::json!({
            "response": "ENCsequence",
            "result": true,
            "seqNo": seq2,
            "attr": {
                "resInfo": 0,
                "encriptedData": test_b64_encode(&server_flight_2),
            }
        });
        assert!(
            session
                .handle_inbound_json(&inbound_2, &sender_tx)
                .await
                .expect("handle server flight 2")
                .is_none()
        );

        (session, server_stream, sender_tx, sender_rx, dir)
    }

    #[tokio::test]
    async fn encsequence_handshake_and_encdata_exchange_succeeds() {
        use std::io::Read as _;
        let (mut session, mut server_stream, sender_tx, mut sender_rx, dir) =
            establish_test_elock_session("encseq").await;

        // Handshake completion automatically flushes the queued getElockState over ENCdata.
        let enc_xml = sender_rx.recv().await.expect("queued ENCdata kick");
        let enc_json = extract_kick_payload(&enc_xml);
        assert_eq!(enc_json["request"], "ENCdata");
        let ciphertext = test_b64_decode(enc_json["attr"]["encriptedData"].as_str().unwrap());
        server_stream.get_mut().inbound.extend(ciphertext);

        let mut plain = [0u8; 1024];
        let n = server_stream.read(&mut plain).expect("decrypt getElockState");
        let req: serde_json::Value = serde_json::from_slice(&plain[..n]).expect("valid JSON");
        assert_eq!(req["request"], "getElockState");

        // Ensure session stays healthy after clean close.
        session.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn elock_on_off_state_changes_across_encdata_exchanges() {
        use std::io::{Read as _, Write as _};
        let (mut session, mut server_stream, sender_tx, mut sender_rx, dir) =
            establish_test_elock_session("state").await;

        // Drain initial getElockState request.
        let init_xml = sender_rx.recv().await.expect("initial ENCdata kick");
        let init_json = extract_kick_payload(&init_xml);
        let init_ct = test_b64_decode(init_json["attr"]["encriptedData"].as_str().unwrap());
        server_stream.get_mut().inbound.extend(init_ct);
        let mut buf = [0u8; 1024];
        let _ = server_stream.read(&mut buf).expect("read initial request");

        for (i, expected_state) in [0i32, 1i32, -1i32].into_iter().enumerate() {
            if i > 0 {
                session
                    .request_elock_state(&sender_tx)
                    .await
                    .expect("request next elock state");
                let req_xml = sender_rx.recv().await.expect("next ENCdata kick");
                let req_json = extract_kick_payload(&req_xml);
                let req_ct = test_b64_decode(req_json["attr"]["encriptedData"].as_str().unwrap());
                server_stream.get_mut().inbound.extend(req_ct);
                let _ = server_stream.read(&mut buf).expect("read next request");
            }

            let resp_plain = serde_json::json!({
                "attr": {
                    "elockState": {
                        "elockNum": 2,
                        "elockStateArray": [
                            {
                                "OnOffState": expected_state,
                                "lockAlarmSeqNo": 58809 + i as i64,
                                "lockAlarmState": false
                            },
                            {
                                "OnOffState": -1,
                                "lockAlarmSeqNo": 42143,
                                "lockAlarmState": false
                            }
                        ]
                    }
                },
                "response": "getElockState",
                "result": true,
                "seqNo": 1 + i as i64
            })
            .to_string();

            server_stream
                .write_all(resp_plain.as_bytes())
                .expect("encrypt response");
            server_stream.flush().expect("flush encrypted response");
            let resp_ct = std::mem::take(&mut server_stream.get_mut().outbound);

            let inbound_encdata = serde_json::json!({
                "response": "ENCdata",
                "result": true,
                "seqNo": 10 + i as i64,
                "attr": {
                    "encriptedData": test_b64_encode(&resp_ct),
                }
            });

            let msg = session
                .handle_inbound_json(&inbound_encdata, &sender_tx)
                .await
                .expect("decrypt ENCdata")
                .expect("expected ElockState");

            match msg {
                viana_protocol::lock::DecryptedElockMessage::ElockState(state) => {
                    assert_eq!(state.attr.elock_state.elock_num, 2);
                    assert_eq!(
                        state.attr.elock_state.elock_state_array[0].on_off_state,
                        expected_state
                    );
                    assert_eq!(
                        state.attr.elock_state.elock_state_array[1].on_off_state,
                        -1
                    );
                }
                other => panic!("expected ElockState, got {other:?}"),
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
