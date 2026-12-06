//! Network resources are backend-owned and bound to operation cancellation.
use crate::types::{ErrorCategory, HandleId, HostError, OpContext, Result};
use async_trait::async_trait;
use bytes::Bytes;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct SocketHandle(pub HandleId);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ListenerHandle(pub HandleId);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct UdpSocketHandle(pub HandleId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub addr: SocketAddr,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetHostPattern {
    Any,
    Loopback,
    Ip(IpAddr),
    ExactHost(String),
    SuffixHost(String),
}

impl NetHostPattern {
    fn parse(raw: &str) -> std::result::Result<Self, String> {
        if raw.is_empty()
            || raw.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || raw.contains("://")
            || raw.contains('/')
        {
            return Err("network rule host must be a non-empty hostname, IP, 'loopback', or '*'".into());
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

    fn matches_host(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        match self {
            Self::Any => true,
            Self::Loopback => {
                lower == "localhost"
                    || lower
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            }
            Self::Ip(expected) => lower.parse::<IpAddr>().ok().is_some_and(|ip| ip == *expected),
            Self::ExactHost(expected) => lower == *expected,
            Self::SuffixHost(suffix) => {
                lower == *suffix || lower.ends_with(&format!(".{suffix}"))
            }
        }
    }

    fn matches_ip(&self, ip: IpAddr, resolved_hosts: &[String]) -> bool {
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
    pub fn parse(spec: &str) -> std::result::Result<Self, String> {
        let spec = spec.trim();
        if spec.is_empty()
            || spec.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || spec.contains("://")
            || spec.contains('/')
        {
            return Err("network rule must be 'host', 'host:port', 'loopback[:port]', or '*'".into());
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

fn parse_rule_port(port_str: &str) -> std::result::Result<Option<u16>, String> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPolicy {
    pub disabled: bool,
    pub allow_listen: bool,
    pub allow_udp: bool,
    pub allow_outbound: Vec<NetRule>,
    pub allow_bind: Vec<NetRule>,
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self {
            disabled: false,
            allow_listen: true,
            allow_udp: true,
            allow_outbound: Vec::new(),
            allow_bind: Vec::new(),
        }
    }
}

impl NetPolicy {
    pub fn disabled() -> Self {
        Self {
            disabled: true,
            allow_listen: false,
            allow_udp: false,
            allow_outbound: Vec::new(),
            allow_bind: Vec::new(),
        }
    }

    pub fn check_resolve(&self, host: &str) -> Result<()> {
        if self.disabled {
            return Err(HostError::unsupported_known("net.resolve"));
        }
        if !self.allow_outbound.is_empty()
            && !self.allow_outbound.iter().any(|rule| rule.matches_host(host))
        {
            return Err(HostError::new(
                ErrorCategory::Permission,
                format!("network policy denies resolving host {host}"),
            ));
        }
        Ok(())
    }

    pub fn check_outbound(
        &self,
        op: &'static str,
        addr: SocketAddr,
        resolved_hosts: &[String],
    ) -> Result<()> {
        if self.disabled {
            return Err(HostError::unsupported_known(op));
        }
        if !self.allow_outbound.is_empty()
            && !self
                .allow_outbound
                .iter()
                .any(|rule| rule.matches_socket_addr(addr, resolved_hosts))
        {
            return Err(HostError::new(
                ErrorCategory::Permission,
                format!("network policy denies outbound connection to {addr}"),
            ));
        }
        Ok(())
    }

    pub fn check_bind(&self, op: &'static str, addr: SocketAddr, is_udp: bool) -> Result<()> {
        if self.disabled || (is_udp && !self.allow_udp) || (!is_udp && !self.allow_listen) {
            return Err(HostError::unsupported_known(op));
        }
        let allowed = if self.allow_bind.is_empty() {
            addr.ip().is_loopback()
        } else {
            self.allow_bind
                .iter()
                .any(|rule| rule.matches_socket_addr(addr, &[]))
        };
        if !allowed {
            return Err(HostError::new(
                ErrorCategory::Permission,
                format!("network policy denies binding socket on {addr}"),
            ));
        }
        Ok(())
    }
}

#[async_trait]
pub trait NetApi: Send + Sync {
    async fn resolve(&self, _ctx: &OpContext, _host: &str) -> Result<Vec<IpAddr>> {
        Err(HostError::unsupported_known("net.resolve"))
    }
    async fn connect_tcp(&self, _ctx: &OpContext, _address: SocketAddr) -> Result<SocketHandle> {
        Err(HostError::unsupported_known("net.connect-tcp"))
    }
    async fn listen_tcp(&self, _ctx: &OpContext, _address: SocketAddr) -> Result<ListenerHandle> {
        Err(HostError::unsupported_known("net.listen-tcp"))
    }
    async fn accept(
        &self,
        _ctx: &OpContext,
        _listener: ListenerHandle,
    ) -> Result<(SocketHandle, SocketAddr)> {
        Err(HostError::unsupported_known("net.accept"))
    }
    /// Empty bytes mean EOF. Implementations must enforce max without over-read.
    async fn read(&self, _ctx: &OpContext, _socket: SocketHandle, _max: usize) -> Result<Bytes> {
        Err(HostError::unsupported_known("net.read"))
    }
    /// Returns actual progress; callers must account for short writes.
    async fn write(&self, _ctx: &OpContext, _socket: SocketHandle, _data: Bytes) -> Result<usize> {
        Err(HostError::unsupported_known("net.write"))
    }
    async fn close_socket(&self, _ctx: &OpContext, _socket: SocketHandle) -> Result<()> {
        Err(HostError::unsupported_known("net.close-socket"))
    }
    async fn close_listener(&self, _ctx: &OpContext, _listener: ListenerHandle) -> Result<()> {
        Err(HostError::unsupported_known("net.close-listener"))
    }
    async fn bind_udp(&self, _ctx: &OpContext, _address: SocketAddr) -> Result<UdpSocketHandle> {
        Err(HostError::unsupported_known("net.bind-udp"))
    }
    async fn send_to(
        &self,
        _ctx: &OpContext,
        _socket: UdpSocketHandle,
        _address: SocketAddr,
        _data: Bytes,
    ) -> Result<usize> {
        Err(HostError::unsupported_known("net.send-to"))
    }
    async fn recv_from(
        &self,
        _ctx: &OpContext,
        _socket: UdpSocketHandle,
        _max: usize,
    ) -> Result<Datagram> {
        Err(HostError::unsupported_known("net.recv-from"))
    }
    async fn close_udp(&self, _ctx: &OpContext, _socket: UdpSocketHandle) -> Result<()> {
        Err(HostError::unsupported_known("net.close-udp"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_rule_parses_and_enforces_host_and_port() {
        let local = NetRule::parse("localhost:9222").unwrap();
        assert!(local.matches_host("localhost"));
        assert!(!local.matches_host("example.com"));
        let addr_ok: SocketAddr = "127.0.0.1:9222".parse().unwrap();
        let addr_wrong_port: SocketAddr = "127.0.0.1:80".parse().unwrap();
        assert!(local.matches_socket_addr(addr_ok, &["localhost".into()]));
        assert!(!local.matches_socket_addr(addr_ok, &[]));
        assert!(!local.matches_socket_addr(addr_wrong_port, &["localhost".into()]));

        let ipv6 = NetRule::parse("[::1]:9222").unwrap();
        assert!(ipv6.matches_socket_addr("[::1]:9222".parse().unwrap(), &[]));
        assert!(!ipv6.matches_socket_addr("[::1]:9223".parse().unwrap(), &[]));

        let wild = NetRule::parse("*.example.com:443").unwrap();
        assert!(wild.matches_host("api.example.com"));
        assert!(wild.matches_host("example.com"));
        assert!(!wild.matches_host("badexample.com"));

        assert!(NetRule::parse("http://localhost:9222").is_err());
        assert!(NetRule::parse("localhost:0").is_err());
    }
}
