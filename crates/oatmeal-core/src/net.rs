use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustedProxyError {
    #[error("invalid CIDR {value:?}: {reason}")]
    InvalidCidr { value: String, reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

impl TrustedProxies {
    pub fn parse(cidrs: &[String]) -> Result<Self, TrustedProxyError> {
        let mut nets = Vec::with_capacity(cidrs.len());
        for item in cidrs {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let net = IpNet::from_str(trimmed).map_err(|e| TrustedProxyError::InvalidCidr {
                value: trimmed.to_string(),
                reason: e.to_string(),
            })?;
            // Canonicalize IPv4-mapped IPv6 networks if given in that form.
            let net = match net {
                IpNet::V6(v6) => {
                    let prefix = v6.prefix_len();
                    let net_addr = canonical(IpAddr::V6(v6.network()));
                    let host_addr = canonical(IpAddr::V6(v6.broadcast()));
                    // Only remap clearly IPv4-mapped networks; otherwise keep original.
                    if matches!(net_addr, IpAddr::V4(_)) && matches!(host_addr, IpAddr::V4(_)) {
                        let p = prefix.saturating_sub(96);
                        IpNet::new(net_addr, p).unwrap_or(IpNet::V6(v6))
                    } else {
                        IpNet::V6(v6)
                    }
                }
                other => other,
            };
            nets.push(net);
        }
        Ok(Self { nets })
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.nets.iter().any(|net| net.contains(&ip))
    }

    /// Resolves the real client IP given the socket peer and proxy headers. Forwarding headers
    /// are trusted ONLY when the socket peer is in `trusted_proxy_cidrs`. When trusted,
    /// `X-Real-IP` (overwritten by our nginx edge) is preferred; otherwise `X-Forwarded-For` is
    /// walked right-to-left skipping trusted proxies and the first untrusted address is used.
    pub fn resolve(
        &self,
        peer: IpAddr,
        x_real_ip: Option<&str>,
        x_forwarded_for: Option<&str>,
    ) -> IpAddr {
        let peer = canonical(peer);
        if !self.is_trusted(peer) {
            return peer;
        }
        if let Some(raw) = x_real_ip {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                return canonical(ip);
            }
        }
        if let Some(raw) = x_forwarded_for {
            let parsed: Vec<IpAddr> = raw
                .split(',')
                .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                .map(canonical)
                .collect();
            for ip in parsed.iter().rev() {
                if !self.is_trusted(*ip) {
                    return *ip;
                }
            }
            if let Some(first) = parsed.first() {
                return *first;
            }
        }
        peer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies() -> TrustedProxies {
        TrustedProxies::parse(&["127.0.0.1/32".into(), "10.42.0.1/32".into()]).unwrap()
    }

    #[test]
    fn rejects_invalid_cidrs() {
        assert!(TrustedProxies::parse(&["not-a-cidr".into()]).is_err());
        assert!(TrustedProxies::parse(&["10.0.0.1/99".into()]).is_err());
    }

    #[test]
    fn untrusted_peer_ignores_headers() {
        let p = proxies();
        let peer: IpAddr = "198.51.100.5".parse().unwrap();
        assert_eq!(
            p.resolve(peer, Some("203.0.113.9"), Some("203.0.113.10")),
            peer
        );
    }

    #[test]
    fn trusted_peer_uses_real_ip_then_forwarded_chain() {
        let p = proxies();
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            p.resolve(peer, Some("203.0.113.7"), Some("1.1.1.1")),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        // No X-Real-IP: rightmost untrusted in XFF wins; trusted hops are skipped.
        assert_eq!(
            p.resolve(peer, None, Some("1.1.1.1, 203.0.113.7, 10.42.0.1")),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        // IPv4-mapped peer and client are canonicalized.
        assert_eq!(
            p.resolve(
                "::ffff:127.0.0.1".parse().unwrap(),
                Some("::ffff:203.0.113.8"),
                None
            ),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
    }
}
