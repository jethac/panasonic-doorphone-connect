use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{OnceLock, RwLock};

#[derive(Debug, Clone, Default)]
pub struct IpHints {
    /// Explicit local IPv4 override (e.g. from `--client-ip` or `[media].client_ip`).
    pub client_ip: Option<Ipv4Addr>,
    /// Base LAN IPv4 (e.g. from `[base].lan_ip`), used to pick the right
    /// egress interface via the OS routing table.
    pub base_lan_ip: Option<Ipv4Addr>,
}

static IP_HINTS: OnceLock<RwLock<IpHints>> = OnceLock::new();

fn hints_lock() -> &'static RwLock<IpHints> {
    IP_HINTS.get_or_init(|| RwLock::new(IpHints::default()))
}

/// Called by `viana-ha` after loading `config.toml` (and applying CLI overrides).
pub fn configure(client_ip: Option<Ipv4Addr>, base_lan_ip: Option<Ipv4Addr>) {
    if let Ok(mut guard) = hints_lock().write() {
        guard.client_ip = client_ip.filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
        guard.base_lan_ip = base_lan_ip.filter(|ip| !ip.is_unspecified());
    }
}

/// Update the known base LAN IPv4 (e.g. once `/pair` discovers it).
pub fn set_base_lan_ip(base_lan_ip: Ipv4Addr) {
    if let Ok(mut guard) = hints_lock().write() {
        if !base_lan_ip.is_unspecified() {
            guard.base_lan_ip = Some(base_lan_ip);
        }
    }
}

/// Resolve the local IPv4 to bind/advertise for base communication:
/// 1. Explicit `client_ip` from config/CLI (if set and non-loopback/non-unspecified)
/// 2. Kernel route toward `target_override` or configured `base_lan_ip`
/// 3. Fallback kernel route toward `8.8.8.8:80`
pub fn resolve_local_ip_for(target_override: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    let hints = hints_lock().read().map(|g| g.clone()).unwrap_or_default();

    if let Some(ip) = hints.client_ip {
        return Some(ip);
    }

    let probe_target = target_override
        .or(hints.base_lan_ip)
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), 5060))
        .unwrap_or_else(|| "8.8.8.8:80".parse().expect("valid fallback addr"));

    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(probe_target).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

/// Synchronous local IPv4 resolution using configured hints.
pub fn resolve_local_ip_sync() -> Option<Ipv4Addr> {
    resolve_local_ip_for(None)
}

/// Async wrapper around [`resolve_local_ip_sync`].
pub async fn resolve_local_ip() -> Option<Ipv4Addr> {
    resolve_local_ip_sync()
}

/// Resolve the local IPv4 as a string, falling back to `"0.0.0.0"`.
pub async fn resolve_local_ip_str() -> String {
    resolve_local_ip()
        .await
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "0.0.0.0".to_string())
}
