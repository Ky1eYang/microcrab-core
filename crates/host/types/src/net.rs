//! Network resource handles and host/port authorization patterns.
use crate::types::HandleId;
use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use core::net::{IpAddr, SocketAddr};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SocketHandle(pub HandleId);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListenerHandle(pub HandleId);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UdpSocketHandle(pub HandleId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetHostPattern {
    Any,
    Loopback,
    Ip(IpAddr),
    ExactHost(String),
    SuffixHost(String),
}

impl NetHostPattern {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || raw.contains("://")
            || raw.contains('/')
        {
            return Err(
                "network rule host must be a non-empty hostname, IP, 'loopback', or '*'".into(),
            );
        }
        if raw == "*" {
            return Ok(Self::Any);
        }
        if raw.eq_ignore_ascii_case("loopback") {
            return Ok(Self::Loopback);
        }
        let unbracketed = raw
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(raw);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if let Some(suffix) = raw.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err("network rule wildcard must use '*.domain' form".into());
            }
            return Ok(Self::SuffixHost(suffix.to_ascii_lowercase()));
        }
        if raw.contains('*') || raw.contains('[') || raw.contains(']') {
            return Err("invalid host pattern in network rule".into());
        }
        Ok(Self::ExactHost(raw.to_ascii_lowercase()))
    }

    pub fn matches_host(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        match self {
            Self::Any => true,
            Self::Loopback => {
                lower == "localhost" || lower.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            }
            Self::Ip(expected) => lower
                .parse::<IpAddr>()
                .ok()
                .is_some_and(|ip| ip == *expected),
            Self::ExactHost(expected) => lower == *expected,
            Self::SuffixHost(suffix) => lower == *suffix || lower.ends_with(&format!(".{suffix}")),
        }
    }

    pub fn matches_ip(&self, ip: IpAddr, resolved_hosts: &[String]) -> bool {
        match self {
            Self::Any => true,
            Self::Loopback => ip.is_loopback(),
            Self::Ip(expected) => ip == *expected,
            Self::ExactHost(_) | Self::SuffixHost(_) => {
                resolved_hosts.iter().any(|host| self.matches_host(host))
            }
        }
    }
}

/// Host-enforced `(host/IP, port)` authorization rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRule {
    pub host: NetHostPattern,
    pub port: Option<u16>,
}

impl NetRule {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        if spec.is_empty()
            || spec
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || spec.contains("://")
            || spec.contains('/')
        {
            return Err(
                "network rule must be 'host', 'host:port', 'loopback[:port]', or '*'".into(),
            );
        }
        if let Some(rest) = spec.strip_prefix('[') {
            let (host_part, tail) = rest
                .split_once(']')
                .ok_or_else(|| "unclosed IPv6 bracket in network rule".to_owned())?;
            let port = if tail.is_empty() {
                None
            } else {
                let port_str = tail
                    .strip_prefix(':')
                    .ok_or_else(|| "expected ':port' after IPv6 address".to_owned())?;
                parse_rule_port(port_str)?
            };
            let ip: IpAddr = host_part
                .parse()
                .map_err(|_| "invalid bracketed IP address in network rule".to_owned())?;
            return Ok(Self {
                host: NetHostPattern::Ip(ip),
                port,
            });
        }
        // Only treat trailing ':port' as port when there is a single ':' (not bare IPv6).
        if spec.bytes().filter(|&b| b == b':').count() == 1 {
            let (host_part, port_str) = spec.split_once(':').expect("checked colon count");
            let host = NetHostPattern::parse(host_part)?;
            let port = parse_rule_port(port_str)?;
            return Ok(Self { host, port });
        }
        let host = NetHostPattern::parse(spec)?;
        Ok(Self { host, port: None })
    }

    pub fn matches_host(&self, host: &str) -> bool {
        self.host.matches_host(host)
    }

    pub fn matches_socket_addr(&self, addr: SocketAddr, resolved_hosts: &[String]) -> bool {
        self.port.is_none_or(|port| port == addr.port())
            && self.host.matches_ip(addr.ip(), resolved_hosts)
    }
}

fn parse_rule_port(port_str: &str) -> Result<Option<u16>, String> {
    if port_str == "*" {
        return Ok(None);
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "network rule port must be 1..=65535 or '*'".to_owned())?;
    if port == 0 {
        return Err("network rule port 0 is disallowed".into());
    }
    Ok(Some(port))
}
