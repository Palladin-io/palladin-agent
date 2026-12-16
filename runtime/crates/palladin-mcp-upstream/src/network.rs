use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

use crate::{AnswerBudget, UpstreamError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(120);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(20);
const STREAM_SILENCE: Duration = Duration::from_secs(60);
const USER_AGENT: &str = concat!("palladin-cli/", env!("CARGO_PKG_VERSION"));

/// Trusted roots and the address check every upstream connection passes.
#[derive(Clone)]
pub struct Network {
    roots: RootCertStore,
    resolver: Arc<PublicResolver>,
    pub(crate) operation_timeout: Duration,
    pub(crate) stream_silence: Duration,
    pub(crate) token_timeout: Duration,
    pub(crate) answers: Option<AnswerBudget>,
}

impl Network {
    #[must_use]
    pub fn public() -> Self {
        Self {
            roots: RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
            resolver: Arc::new(PublicResolver::System),
            operation_timeout: OPERATION_TIMEOUT,
            stream_silence: STREAM_SILENCE,
            token_timeout: TOKEN_TIMEOUT,
            answers: None,
        }
    }

    /// Counts the answers of MCP servers against a budget that other clients share.
    #[must_use]
    pub fn with_answer_budget(mut self, answers: AnswerBudget) -> Self {
        self.answers = Some(answers);
        self
    }

    /// The longest time a request for new tokens can take.
    #[must_use]
    pub const fn token_timeout(&self) -> Duration {
        self.token_timeout
    }

    /// Trusts one test certificate, answers DNS from `lookup` and dials `dial(address)` for an
    /// address that passed the check. Nothing outside this host is ever contacted.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn for_tests(
        certificate: rustls::pki_types::CertificateDer<'static>,
        lookup: impl Fn(&str) -> Vec<IpAddr> + Send + Sync + 'static,
        dial: SocketAddr,
    ) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(certificate).expect("test certificate");
        Self {
            roots,
            resolver: Arc::new(PublicResolver::Test {
                lookup: Box::new(lookup),
                dial,
            }),
            operation_timeout: OPERATION_TIMEOUT,
            stream_silence: STREAM_SILENCE,
            token_timeout: TOKEN_TIMEOUT,
            answers: None,
        }
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_timeouts(mut self, operation: Duration, stream_silence: Duration) -> Self {
        self.operation_timeout = operation;
        self.stream_silence = stream_silence;
        self
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_token_timeout(mut self, timeout: Duration) -> Self {
        self.token_timeout = timeout;
        self
    }

    pub(crate) fn http_client(&self) -> Result<reqwest::Client, UpstreamError> {
        let mut tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| UpstreamError::InvalidConfiguration)?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .no_proxy()
            .dns_resolver(Arc::clone(&self.resolver))
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| UpstreamError::InvalidConfiguration)
    }
}

impl std::fmt::Debug for Network {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Network")
    }
}

#[cfg(feature = "test-support")]
type TestLookup = Box<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

/// Resolves a name once and hands exactly the checked addresses to the connector, so a second
/// DNS answer cannot replace them.
enum PublicResolver {
    System,
    #[cfg(feature = "test-support")]
    Test {
        lookup: TestLookup,
        dial: SocketAddr,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("the host has no usable public address")]
struct NoPublicAddress;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        match self {
            Self::System => Box::pin(async move {
                let addresses = tokio::net::lookup_host((name.as_str(), 0))
                    .await
                    .map_err(|_| NoPublicAddress)?
                    .collect::<Vec<_>>();
                if !all_public(addresses.iter().map(SocketAddr::ip)) {
                    return Err(NoPublicAddress.into());
                }
                Ok(Box::new(addresses.into_iter()) as Addrs)
            }),
            #[cfg(feature = "test-support")]
            Self::Test { lookup, dial } => {
                let checked = all_public(lookup(name.as_str()).into_iter());
                let dial = *dial;
                Box::pin(async move {
                    if !checked {
                        return Err(NoPublicAddress.into());
                    }
                    Ok(Box::new(std::iter::once(dial)) as Addrs)
                })
            }
        }
    }
}

/// One private answer rejects the whole name: mixing both is how rebinding starts.
fn all_public(addresses: impl Iterator<Item = IpAddr>) -> bool {
    let mut addresses = addresses.peekable();
    addresses.peek().is_some()
        && addresses.all(|address| match address {
            IpAddr::V4(address) => is_public_v4(address),
            IpAddr::V6(address) => is_public_v6(address),
        })
}

/// IANA special-purpose IPv4 blocks, multicast and reserved space are not public.
fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 168, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

/// Only global unicast `2000::/3` is public, without protocol assignments (Teredo included),
/// documentation and 6to4. Mapped, translated, unique local and link-local space is outside it.
fn is_public_v6(address: Ipv6Addr) -> bool {
    let [a, b, ..] = address.segments();
    (0x2000..=0x3fff).contains(&a)
        && !matches!((a, b), (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _))
        && !(a == 0x3fff && b < 0x1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(address: &str) -> bool {
        all_public(std::iter::once(address.parse::<IpAddr>().expect("address")))
    }

    #[test]
    fn every_non_public_range_is_rejected() {
        for address in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "::8.8.8.8",
            "64:ff9b::7f00:1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!public(address), "{address}");
        }
        for address in [
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "2001:4860:4860::8888",
            "2606:4700::1111",
        ] {
            assert!(public(address), "{address}");
        }
    }

    /// The production resolver with the one name that resolves without a network.
    #[tokio::test]
    async fn the_system_resolver_applies_the_same_check() {
        let name = "localhost".parse::<Name>().expect("name");
        assert!(PublicResolver::System.resolve(name).await.is_err());
    }

    #[test]
    fn one_private_answer_rejects_the_whole_name() {
        let addresses = |texts: &[&str]| {
            texts
                .iter()
                .map(|text| text.parse().expect("address"))
                .collect::<Vec<IpAddr>>()
        };
        assert!(all_public(
            addresses(&["8.8.8.8", "2606:4700::1111"]).into_iter()
        ));
        assert!(!all_public(addresses(&["8.8.8.8", "10.0.0.1"]).into_iter()));
        assert!(!all_public(addresses(&["::1", "8.8.8.8"]).into_iter()));
        assert!(!all_public(std::iter::empty()));
    }
}
