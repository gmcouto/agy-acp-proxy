//! Cross-platform Tailscale/Tailnet and LAN interface detection for Web UI binding.
//!
//! Uses zero `unsafe` code: probes `tailscale status --json --peers=false` with a bounded timeout
//! (for authoritative `BackendState == "Running"`, Tailscale IPs, and MagicDNS names) and falls
//! back to OS interface enumeration via `sysinfo::Networks` only when the `tailscale` CLI is
//! unavailable.

use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use sysinfo::Networks;
use tokio::process::Command;

const TAILSCALE_CLI_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Detected local Tailscale/Tailnet node network details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleInfo {
    /// Primary Tailscale CGNAT IPv4 address (`100.64.0.0/10`).
    pub ipv4: Ipv4Addr,
    /// Optional Tailscale IPv6 address (`fd7a:115c:a1e0::/48`).
    pub ipv6: Option<Ipv6Addr>,
    /// Optional MagicDNS FQDN (lowercased, trailing `.` stripped), e.g. `node.tail1234.ts.net`.
    pub magic_dns_name: Option<String>,
    /// Optional short MagicDNS hostname (lowercased), e.g. `node`.
    pub short_host_name: Option<String>,
}

/// Three-state result of probing the `tailscale` CLI so an authoritative `"Stopped"` /
/// `"NeedsLogin"` state does not fall back to stale OS virtual adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TailscaleCliProbe {
    /// `tailscale status --json` succeeded and reported `BackendState == "Running"`.
    Running(TailscaleInfo),
    /// `tailscale status --json` succeeded and authoritatively reported Tailscale is not running
    /// (e.g. `Stopped`, `NeedsLogin`, `NoState`).
    NotRunning,
    /// The `tailscale` CLI was not found, failed to execute, timed out, or returned unparseable output.
    Unavailable,
}

/// Returns `true` when `ip` lies within Tailscale's RFC 6598 CGNAT range (`100.64.0.0/10`).
pub fn is_tailscale_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let [first, second, _, _] = ip.octets();
    first == 100 && (second & 0b1100_0000) == 64
}

/// Returns `true` when `ip` lies within Tailscale's ULA IPv6 range (`fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
}

/// Returns `true` when an OS network interface name looks like a Tailscale adapter.
///
/// On Windows and Linux, Tailscale names its adapter `Tailscale` or `tailscale0` (`tailscale*`).
/// On macOS/BSD, Tailscale uses `utun<N>` paired with a `100.64.0.0/10` IPv4 address.
pub fn is_tailscale_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with("tailscale") {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        if lower
            .strip_prefix("utun")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

/// Formats an IP address for use in an HTTP URL authority (`1.2.3.4` or `[::1]`).
pub fn format_url_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

#[derive(Debug, Deserialize)]
struct TailscaleStatusJson {
    #[serde(rename = "BackendState")]
    backend_state: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "Self")]
    self_node: Option<TailscaleSelfNode>,
}

#[derive(Debug, Deserialize)]
struct TailscaleSelfNode {
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
    #[serde(rename = "HostName")]
    host_name: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
}

/// Parses `tailscale status --json` output into [`TailscaleInfo`] when `BackendState == "Running"`
/// and a valid `100.64.0.0/10` Tailscale IPv4 address is present.
pub fn parse_tailscale_status_json(raw: &str) -> Option<TailscaleInfo> {
    match parse_tailscale_status_probe(raw) {
        TailscaleCliProbe::Running(info) => Some(info),
        TailscaleCliProbe::NotRunning | TailscaleCliProbe::Unavailable => None,
    }
}

pub(crate) fn parse_tailscale_status_probe(raw: &str) -> TailscaleCliProbe {
    let Ok(parsed) = serde_json::from_str::<TailscaleStatusJson>(raw) else {
        return TailscaleCliProbe::Unavailable;
    };
    let Some(state) = parsed.backend_state.as_deref() else {
        return TailscaleCliProbe::Unavailable;
    };
    if !state.eq_ignore_ascii_case("Running") {
        return TailscaleCliProbe::NotRunning;
    }

    let mut ipv4: Option<Ipv4Addr> = None;
    let mut ipv6: Option<Ipv6Addr> = None;

    let self_ips = parsed
        .self_node
        .as_ref()
        .map(|node| node.tailscale_ips.as_slice())
        .unwrap_or(&[]);

    for ip_str in parsed.tailscale_ips.iter().chain(self_ips.iter()) {
        if let Ok(ip) = ip_str.trim().parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) if ipv4.is_none() && is_tailscale_cgnat_ipv4(v4) => {
                    ipv4 = Some(v4);
                }
                IpAddr::V6(v6) if ipv6.is_none() && is_tailscale_ipv6(v6) => {
                    ipv6 = Some(v6);
                }
                _ => {}
            }
        }
    }

    let Some(ipv4) = ipv4 else {
        return TailscaleCliProbe::NotRunning;
    };

    let magic_dns_name = parsed
        .self_node
        .as_ref()
        .and_then(|node| node.dns_name.as_deref())
        .and_then(sanitize_dns_name);

    // Derive the MagicDNS short name from the first label of `Self.DNSName` when present
    // (handles Tailscale deduplication like `laptop-1.tail1234.ts.net`), falling back to `Self.HostName`.
    let short_from_dns = magic_dns_name
        .as_deref()
        .and_then(|fqdn| fqdn.split('.').next())
        .and_then(sanitize_dns_name);
    let short_from_host = parsed
        .self_node
        .as_ref()
        .and_then(|node| node.host_name.as_deref())
        .and_then(sanitize_dns_name);
    let short_host_name = short_from_dns
        .or(short_from_host)
        .filter(|short| Some(short.as_str()) != magic_dns_name.as_deref());

    TailscaleCliProbe::Running(TailscaleInfo {
        ipv4,
        ipv6,
        magic_dns_name,
        short_host_name,
    })
}

pub(crate) fn sanitize_dns_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let labels_valid = trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    labels_valid.then_some(trimmed)
}

/// Detects an active Tailscale/Tailnet interface on this machine.
///
/// Prefers `tailscale status --json --peers=false` (to verify `BackendState == "Running"` and
/// capture MagicDNS hostnames). Falls back to OS network interface inspection via
/// `sysinfo::Networks` **only** when the `tailscale` CLI is unavailable — never when the CLI
/// authoritatively reports `Stopped` / `NeedsLogin`.
pub async fn detect_tailscale() -> Option<TailscaleInfo> {
    match probe_tailscale_cli().await {
        TailscaleCliProbe::Running(info) => Some(info),
        TailscaleCliProbe::NotRunning => None,
        TailscaleCliProbe::Unavailable => {
            tokio::task::spawn_blocking(detect_tailscale_from_interfaces)
                .await
                .ok()
                .flatten()
        }
    }
}

async fn probe_tailscale_cli() -> TailscaleCliProbe {
    for candidate in tailscale_cli_candidates() {
        let mut cmd = Command::new(&candidate);
        cmd.args(["status", "--json", "--peers=false"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let output = match tokio::time::timeout(TAILSCALE_CLI_TIMEOUT, cmd.output()).await {
            Ok(Ok(output)) if output.status.success() => output,
            _ => continue,
        };

        if let Ok(stdout) = String::from_utf8(output.stdout) {
            match parse_tailscale_status_probe(&stdout) {
                TailscaleCliProbe::Unavailable => continue,
                authoritative => return authoritative,
            }
        }
    }
    TailscaleCliProbe::Unavailable
}

fn tailscale_cli_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    #[cfg(windows)]
    {
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join("Tailscale").join("tailscale.exe"));
        }
        let default_win = PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe");
        if !candidates.contains(&default_win) {
            candidates.push(default_win);
        }
        candidates.push(PathBuf::from("tailscale.exe"));
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from(
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        ));
        candidates.push(PathBuf::from("/opt/homebrew/bin/tailscale"));
        candidates.push(PathBuf::from("/usr/local/bin/tailscale"));
        candidates.push(PathBuf::from("/usr/bin/tailscale"));
        candidates.push(PathBuf::from("tailscale"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        candidates.push(PathBuf::from("/usr/bin/tailscale"));
        candidates.push(PathBuf::from("/usr/local/bin/tailscale"));
        candidates.push(PathBuf::from("tailscale"));
    }

    candidates
}

fn detect_tailscale_from_interfaces() -> Option<TailscaleInfo> {
    let networks = Networks::new_with_refreshed_list();
    let entries: Vec<(String, Vec<IpAddr>)> = networks
        .iter()
        .map(|(name, data)| {
            let ips = data.ip_networks().iter().map(|net| net.addr).collect();
            (name.clone(), ips)
        })
        .collect();
    select_tailscale_from_interface_list(&entries)
}

/// Pure selection helper for OS interface enumeration (deterministic ordering; unit-tested directly).
pub(crate) fn select_tailscale_from_interface_list(
    interfaces: &[(String, Vec<IpAddr>)],
) -> Option<TailscaleInfo> {
    let mut sorted: Vec<(&str, &[IpAddr])> = interfaces
        .iter()
        .map(|(name, ips)| (name.as_str(), ips.as_slice()))
        .collect();
    sorted.sort_by_key(|(name, _)| *name);

    for (name, ips) in sorted {
        if !is_tailscale_interface_name(name) {
            continue;
        }
        let mut ipv4s: Vec<Ipv4Addr> = ips
            .iter()
            .filter_map(|ip| match *ip {
                IpAddr::V4(v4) if is_tailscale_cgnat_ipv4(v4) => Some(v4),
                _ => None,
            })
            .collect();
        ipv4s.sort();

        let mut ipv6s: Vec<Ipv6Addr> = ips
            .iter()
            .filter_map(|ip| match *ip {
                IpAddr::V6(v6) if is_tailscale_ipv6(v6) => Some(v6),
                _ => None,
            })
            .collect();
        ipv6s.sort();

        if let Some(v4) = ipv4s.into_iter().next() {
            return Some(TailscaleInfo {
                ipv4: v4,
                ipv6: ipv6s.into_iter().next(),
                magic_dns_name: None,
                short_host_name: None,
            });
        }
    }
    None
}

/// Detects the best non-loopback LAN IPv4 address for advertising a `0.0.0.0` URL when Tailscale
/// is not available.
pub async fn detect_best_lan_ipv4() -> Option<Ipv4Addr> {
    tokio::task::spawn_blocking(detect_best_lan_ipv4_sync)
        .await
        .ok()
        .flatten()
}

fn detect_best_lan_ipv4_sync() -> Option<Ipv4Addr> {
    let networks = Networks::new_with_refreshed_list();
    let entries: Vec<(String, Vec<IpAddr>)> = networks
        .iter()
        .map(|(name, data)| {
            let ips = data.ip_networks().iter().map(|net| net.addr).collect();
            (name.clone(), ips)
        })
        .collect();
    select_best_lan_ipv4_from_interface_list(&entries)
}

/// Pure LAN IPv4 ranking helper (deterministic ordering; unit-tested directly).
///
/// Prefers RFC 1918 private LAN addresses on non-virtual adapters, avoiding loopback (`127.0.0.0/8`),
/// link-local (`169.254.0.0/16`), unspecified (`0.0.0.0`), and multicast addresses.
pub(crate) fn select_best_lan_ipv4_from_interface_list(
    interfaces: &[(String, Vec<IpAddr>)],
) -> Option<Ipv4Addr> {
    let mut candidates: Vec<(Reverse<u8>, &str, Ipv4Addr)> = Vec::new();

    for (name, ips) in interfaces {
        let virtual_iface = is_likely_virtual_interface_name(name);
        for ip in ips {
            let IpAddr::V4(v4) = *ip else {
                continue;
            };
            if v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                continue;
            }
            let score = match (virtual_iface, v4.is_private(), is_tailscale_cgnat_ipv4(v4)) {
                (false, true, _) => 4,
                (false, false, false) => 3,
                (true, true, _) => 2,
                _ => 1,
            };
            candidates.push((Reverse(score), name.as_str(), v4));
        }
    }

    candidates.sort();
    candidates.into_iter().next().map(|(_, _, ip)| ip)
}

fn is_likely_virtual_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.contains("vethernet")
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("virbr")
        || lower.starts_with("veth")
        || lower.contains("wsl")
        || lower.contains("vboxnet")
        || lower.contains("vmnet")
        || lower.contains("virtual")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_cgnat_ipv4_and_ipv6_classification() {
        assert!(is_tailscale_cgnat_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_tailscale_cgnat_ipv4(Ipv4Addr::new(100, 99, 24, 73)));
        assert!(is_tailscale_cgnat_ipv4(Ipv4Addr::new(100, 127, 255, 254)));

        assert!(!is_tailscale_cgnat_ipv4(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(!is_tailscale_cgnat_ipv4(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(!is_tailscale_cgnat_ipv4(Ipv4Addr::new(192, 168, 1, 15)));
        assert!(!is_tailscale_cgnat_ipv4(Ipv4Addr::LOCALHOST));

        assert!(is_tailscale_ipv6(
            "fd7a:115c:a1e0::4a2a:184a".parse().expect("ipv6")
        ));
        assert!(!is_tailscale_ipv6("::1".parse().expect("loopback ipv6")));
        assert!(!is_tailscale_ipv6(
            "fe80::1".parse().expect("link-local ipv6")
        ));
    }

    #[test]
    fn parses_running_tailscale_status_json_and_distinguishes_stopped_vs_unavailable() {
        let running_json = r#"{
            "BackendState": "Running",
            "TailscaleIPs": ["100.99.24.73", "fd7a:115c:a1e0::4a2a:184a"],
            "Self": {
                "DNSName": "Laptop-1.Tail798136.ts.net.",
                "HostName": "Laptop"
            }
        }"#;
        let info = parse_tailscale_status_json(running_json).expect("running tailscale");
        assert_eq!(info.ipv4, Ipv4Addr::new(100, 99, 24, 73));
        assert_eq!(
            info.ipv6,
            Some("fd7a:115c:a1e0::4a2a:184a".parse().expect("ipv6"))
        );
        assert_eq!(
            info.magic_dns_name.as_deref(),
            Some("laptop-1.tail798136.ts.net")
        );
        // Short name comes from DNSName's first label (handles deduplicated node names).
        assert_eq!(info.short_host_name.as_deref(), Some("laptop-1"));

        // Self.TailscaleIPs fallback when top-level TailscaleIPs is absent.
        let self_ips_only = r#"{
            "BackendState": "Running",
            "Self": {
                "TailscaleIPs": ["100.77.1.2"],
                "HostName": "box"
            }
        }"#;
        let self_info = parse_tailscale_status_json(self_ips_only).expect("self ips");
        assert_eq!(self_info.ipv4, Ipv4Addr::new(100, 77, 1, 2));
        assert_eq!(self_info.short_host_name.as_deref(), Some("box"));

        // Stopped / NeedsLogin must return NotRunning (NOT Unavailable), preventing stale-adapter fallback.
        let stopped_json = r#"{
            "BackendState": "Stopped",
            "TailscaleIPs": ["100.99.24.73"]
        }"#;
        assert_eq!(
            parse_tailscale_status_probe(stopped_json),
            TailscaleCliProbe::NotRunning
        );
        assert!(parse_tailscale_status_json(stopped_json).is_none());

        let needs_login_json = r#"{
            "BackendState": "NeedsLogin",
            "TailscaleIPs": []
        }"#;
        assert_eq!(
            parse_tailscale_status_probe(needs_login_json),
            TailscaleCliProbe::NotRunning
        );

        assert_eq!(
            parse_tailscale_status_probe("not valid json"),
            TailscaleCliProbe::Unavailable
        );
    }

    #[test]
    fn sanitize_dns_name_enforces_rfc1123_labels() {
        assert_eq!(
            sanitize_dns_name("Node-1.Tail123.ts.net."),
            Some("node-1.tail123.ts.net".to_owned())
        );
        for bad in [
            "",
            ".leading.dot",
            "a..b",
            "-leading-dash",
            "trailing-dash-",
            "a.-bad.com",
            "a.bad-.com",
            "bad host.com",
            "evil@host.com",
            "host/path",
            &"a".repeat(64),
        ] {
            assert!(
                sanitize_dns_name(bad).is_none(),
                "expected sanitize_dns_name to reject {bad:?}"
            );
        }
    }

    #[test]
    fn selects_tailscale_from_interface_list_without_false_positives() {
        let interfaces = vec![
            (
                "Ethernet".to_owned(),
                vec![IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))],
            ),
            (
                "Tailscale".to_owned(),
                vec![
                    IpAddr::V4(Ipv4Addr::new(100, 99, 24, 73)),
                    IpAddr::V6("fd7a:115c:a1e0::1".parse().expect("ipv6")),
                ],
            ),
        ];
        let detected = select_tailscale_from_interface_list(&interfaces).expect("tailscale");
        assert_eq!(detected.ipv4, Ipv4Addr::new(100, 99, 24, 73));
        assert_eq!(
            detected.ipv6,
            Some("fd7a:115c:a1e0::1".parse().expect("ipv6"))
        );

        // ISP CGNAT on Ethernet alone must NOT be misidentified as Tailscale.
        let isp_cgnat_only = vec![(
            "Ethernet".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))],
        )];
        assert!(select_tailscale_from_interface_list(&isp_cgnat_only).is_none());
    }

    #[test]
    fn selects_best_lan_ipv4_preferring_physical_private_adapters_deterministically() {
        let interfaces = vec![
            ("Loopback".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            (
                "Wi-Fi".to_owned(),
                vec![IpAddr::V4(Ipv4Addr::new(169, 254, 10, 5))],
            ),
            (
                "vEthernet (Default Switch)".to_owned(),
                vec![IpAddr::V4(Ipv4Addr::new(172, 30, 96, 1))],
            ),
            (
                "Ethernet".to_owned(),
                vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 15))],
            ),
        ];
        assert_eq!(
            select_best_lan_ipv4_from_interface_list(&interfaces),
            Some(Ipv4Addr::new(192, 168, 1, 15))
        );
    }
}
