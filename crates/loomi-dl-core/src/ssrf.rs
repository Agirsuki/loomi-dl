use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use url::Url;

use crate::error::{ErrorCode, LoomiError, LoomiResult};

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns `true` if `ip` belongs to loopback, private RFC1918, CGNAT, link-local,
/// unspecified, multicast, broadcast, documentation, or IPv6 ULA/transition/mapped-private ranges.
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            let seg = v6.segments();
            // IPv4-compatible IPv6 ::/96 (deprecated transition form)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return v6.is_loopback() || v6.is_unspecified() || is_blocked_v4(embedded);
            }
            // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return is_blocked_v4(embedded);
            }
            // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
                return true;
            }
            // 6to4 2002::/16 -> inspect embedded IPv4 in segments 1..=2
            if seg[0] == 0x2002 {
                let embedded = Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    seg[1] as u8,
                    (seg[2] >> 8) as u8,
                    seg[2] as u8,
                );
                return is_blocked_v4(embedded);
            }
            // Teredo 2001:0000::/32 -> client IPv4 is XORed with 0xffffffff in segments 6..=7
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                let embedded = Ipv4Addr::new(
                    ((seg[6] >> 8) as u8) ^ 0xff,
                    (seg[6] as u8) ^ 0xff,
                    ((seg[7] >> 8) as u8) ^ 0xff,
                    (seg[7] as u8) ^ 0xff,
                );
                return is_blocked_v4(embedded);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique Local Addresses fc00::/7
                || (seg[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfe80
                // Documentation 2001:db8::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped.is_loopback()
            } else {
                v6.is_loopback()
            }
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        // Current network 0.0.0.0/8
        || oct[0] == 0
        // Carrier-grade NAT 100.64.0.0/10
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
        // IETF protocol assignments 192.0.0.0/24
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        // Documentation TEST-NET-1/2/3
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        // Benchmarking 198.18.0.0/15
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        // Reserved 240.0.0.0/4
        || oct[0] >= 240
}

fn is_loopback_hostname(host: &str) -> bool {
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    norm == "localhost" || norm.ends_with(".localhost")
}

/// Validates URL scheme (`http`/`https` only; rejects `file://` etc.) and resolves DNS
/// with a bounded default timeout to block private, link-local, reserved, and (unless
/// `allow_loopback`) loopback targets.
pub async fn validate_url_and_dns(raw_url: &str, allow_loopback: bool) -> LoomiResult<Url> {
    validate_url_and_dns_with_timeout(raw_url, allow_loopback, DNS_LOOKUP_TIMEOUT).await
}

/// Validates URL scheme and resolves DNS within `timeout` so callers (such as plugin
/// `host.http`) enforce a single end-to-end deadline.
pub async fn validate_url_and_dns_with_timeout(
    raw_url: &str,
    allow_loopback: bool,
    timeout: Duration,
) -> LoomiResult<Url> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "malformed URL"))?;
    validate_parsed_url_and_dns_with_timeout(&parsed, allow_loopback, timeout).await?;
    Ok(parsed)
}

/// Validates an already-parsed URL against scheme and DNS SSRF rules.
pub async fn validate_parsed_url_and_dns(parsed: &Url, allow_loopback: bool) -> LoomiResult<()> {
    validate_parsed_url_and_dns_with_timeout(parsed, allow_loopback, DNS_LOOKUP_TIMEOUT).await
}

/// Validates an already-parsed URL against scheme and DNS SSRF rules with bounded DNS timeout.
pub async fn validate_parsed_url_and_dns_with_timeout(
    parsed: &Url,
    allow_loopback: bool,
    timeout: Duration,
) -> LoomiResult<()> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            format!("unsupported URL scheme: {}", parsed.scheme()),
        ));
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| LoomiError::new(ErrorCode::InvalidUrl, "URL missing host"))?;
    let host_clean = host_str.trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        return check_ip_allowed(ip, allow_loopback);
    }

    if !allow_loopback && is_loopback_hostname(host_clean) {
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            "loopback host blocked by SSRF policy",
        ));
    }

    if timeout.is_zero() {
        return Err(LoomiError::new(
            ErrorCode::NetworkErrorOrTimeout,
            "DNS resolution deadline exceeded",
        ));
    }

    let port = parsed.port_or_known_default().unwrap_or(80);
    let lookup_target = format!("{host_clean}:{port}");
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host(lookup_target))
            .await
            .map_err(|_| {
                LoomiError::new(
                    ErrorCode::NetworkErrorOrTimeout,
                    format!("DNS resolution timed out for host {host_clean}"),
                )
            })?
            .map_err(|err| {
                LoomiError::new(
                    ErrorCode::NetworkErrorOrTimeout,
                    format!("DNS resolution failed for host {host_clean}: {err}"),
                )
            })?
            .collect();

    if addrs.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::NetworkErrorOrTimeout,
            format!("DNS returned no addresses for host {host_clean}"),
        ));
    }

    for addr in addrs {
        check_ip_allowed(addr.ip(), allow_loopback)?;
    }
    Ok(())
}

/// Validates only the syntactic scheme and literal IP/hostname without DNS lookup
/// (used in offline detection paths).
pub fn validate_http_url_syntax(raw_url: &str, allow_loopback: bool) -> LoomiResult<Url> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "malformed URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            format!("unsupported URL scheme: {}", parsed.scheme()),
        ));
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| LoomiError::new(ErrorCode::InvalidUrl, "URL missing host"))?;
    let host_clean = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        check_ip_allowed(ip, allow_loopback)?;
    } else if !allow_loopback && is_loopback_hostname(host_clean) {
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            "loopback host blocked by SSRF policy",
        ));
    }
    Ok(parsed)
}

fn check_ip_allowed(ip: IpAddr, allow_loopback: bool) -> LoomiResult<()> {
    if is_loopback_ip(ip) {
        if allow_loopback {
            return Ok(());
        }
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            "loopback address blocked by SSRF policy",
        ));
    }
    if is_private_or_loopback_ip(ip) {
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            "private or reserved IP address blocked by SSRF policy",
        ));
    }
    Ok(())
}

static DOMAIN_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$")
        .unwrap()
});

/// Normalize a single domain shared by manifest and download redirect policy.
pub fn validate_domain_entry(raw: &str, allow_loopback: bool) -> LoomiResult<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.contains('*') || norm.contains('/') || norm.contains(':') {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("invalid allowed domain '{raw}' (wildcards, ports, and paths forbidden)"),
        ));
    }
    if let Ok(url::Host::Ipv4(raw_ip)) = url::Host::parse(&norm) {
        let ip = IpAddr::V4(raw_ip);
        if is_loopback_ip(ip) && allow_loopback {
            return Ok(norm);
        }
        if is_private_or_loopback_ip(ip) {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("private or loopback IP '{raw}' forbidden in plugin domain allowlist"),
            ));
        }
        return Ok(norm);
    }
    if !DOMAIN_RE.is_match(&norm) || (!allow_loopback && is_loopback_hostname(&norm)) {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("malformed domain '{raw}'"),
        ));
    }
    Ok(norm)
}

/// Accept HTTPS challenge pages and explicitly enabled loopback test servers only.
pub fn validate_challenge_url(raw: &str, allow_loopback: bool) -> LoomiResult<Url> {
    let invalid = || LoomiError::new(ErrorCode::ProviderUpstreamChanged, "invalid challenge URL");
    let url = validate_http_url_syntax(raw, allow_loopback).map_err(|_| invalid())?;
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let local = is_loopback_hostname(host) || host.parse().is_ok_and(is_loopback_ip);
    if !url.username().is_empty()
        || url.password().is_some()
        || raw.contains(['\r', '\n'])
        || !(url.scheme() == "https" || allow_loopback && local)
    {
        return Err(invalid());
    }
    Ok(url)
}
