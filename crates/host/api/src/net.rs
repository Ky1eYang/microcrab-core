//! Network resources are backend-owned and bound to operation cancellation.
pub use microcrab_host_types::net::*;

#[cfg(feature = "std")]
pub use os::*;

#[cfg(feature = "std")]
mod os {
    use super::*;
    use crate::types::{ErrorCategory, HostError, OpContext, Result};
    use async_trait::async_trait;
    use bytes::Bytes;
    use std::net::{IpAddr, SocketAddr};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Datagram {
        pub addr: SocketAddr,
        pub data: Bytes,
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
                && !self
                    .allow_outbound
                    .iter()
                    .any(|rule| rule.matches_host(host))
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
        async fn listen_tcp(
            &self,
            _ctx: &OpContext,
            _address: SocketAddr,
        ) -> Result<ListenerHandle> {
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
        async fn write(
            &self,
            _ctx: &OpContext,
            _socket: SocketHandle,
            _data: Bytes,
        ) -> Result<usize> {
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
}
