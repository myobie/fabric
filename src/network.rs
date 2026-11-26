//! How this machine reaches relays: which relays, through which HTTP(S)
//! proxy, trusting which certificate authorities.
//!
//! The defaults suit a laptop: n0's public relays, a proxy only if the
//! environment names one, and the web's usual roots. A cloud sandbox whose
//! only way out is an HTTPS proxy, possibly one that re-signs TLS, needs all
//! three knobs, which is why they exist:
//!
//! ```toml
//! [network]
//! relays = ["https://relay.example.com"]   # default: n0's relays
//! proxy = "env"                            # "env" (default), "none", or a URL
//! extra_ca_roots = ["/etc/ssl/proxy-ca.pem"]
//! discovery = "https://pkarr.example.com/pkarr"   # default: "n0"
//! ```
//!
//! `discovery` is where this machine publishes its address and looks up
//! others' by node ID: n0's DNS service by default, or a pkarr relay you run.
//! A self-hosted mesh sets both `relays` and `discovery`; so does the test
//! harness, which runs both on loopback.
//!
//! `fabric up --relay URL --proxy VALUE --ca-root PATH --discovery VALUE`
//! writes the same section, so provisioning can be either a command or a file.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use iroh::{
    RelayMap, RelayMode, RelayUrl,
    address_lookup::{AddrFilter, PkarrPublisher, PkarrResolver},
    endpoint::Builder,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};

/// Where proxy settings come from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Proxy {
    /// Use `HTTP_PROXY` / `HTTPS_PROXY` (either case) if set, else connect
    /// directly. iroh ignores these variables unless asked, so this is what
    /// makes fabric work in a sandbox whose only way out is a proxy.
    #[default]
    Env,
    /// Never use a proxy, whatever the environment says.
    None,
    /// Always use this proxy.
    Url(url::Url),
}

impl Serialize for Proxy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Proxy::Env => serializer.serialize_str("env"),
            Proxy::None => serializer.serialize_str("none"),
            Proxy::Url(url) => serializer.serialize_str(url.as_str()),
        }
    }
}

impl<'de> Deserialize<'de> for Proxy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for Proxy {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw {
            "env" => Ok(Proxy::Env),
            "none" => Ok(Proxy::None),
            url => {
                let parsed = url::Url::parse(url)
                    .with_context(|| format!("proxy {url:?} is not \"env\", \"none\" or a URL"))?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    bail!("proxy {url:?} must be an http:// or https:// URL");
                }
                Ok(Proxy::Url(parsed))
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Relays to use instead of n0's. Empty means n0's defaults.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    #[serde(default, skip_serializing_if = "is_env")]
    pub proxy: Proxy,
    /// PEM files of certificate authorities to trust for relay TLS, in
    /// addition to the web's usual roots. For a proxy that re-signs TLS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ca_roots: Vec<PathBuf>,
    /// Where addresses are published and looked up.
    #[serde(default, skip_serializing_if = "Discovery::is_n0")]
    pub discovery: Discovery,
}

/// Where a machine publishes its address and finds other machines' by ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Discovery {
    /// n0's DNS discovery service.
    #[default]
    N0,
    /// A pkarr relay: addresses are PUT to and resolved from `<url>/<z32 id>`.
    /// Direct addresses are published too, not just the home relay, because
    /// a relay you run is not a public server that should not see them.
    Pkarr(url::Url),
}

impl Discovery {
    fn is_n0(&self) -> bool {
        *self == Discovery::N0
    }
}

impl Serialize for Discovery {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Discovery::N0 => serializer.serialize_str("n0"),
            Discovery::Pkarr(url) => serializer.serialize_str(url.as_str()),
        }
    }
}

impl<'de> Deserialize<'de> for Discovery {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for Discovery {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        if raw == "n0" {
            return Ok(Discovery::N0);
        }
        let parsed = url::Url::parse(raw)
            .with_context(|| format!("discovery {raw:?} is not \"n0\" or a pkarr relay URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("discovery {raw:?} must be an http:// or https:// URL");
        }
        Ok(Discovery::Pkarr(parsed))
    }
}

fn is_env(proxy: &Proxy) -> bool {
    *proxy == Proxy::Env
}

impl NetworkConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Result<()> {
        self.relay_urls()?;
        Ok(())
    }

    fn relay_urls(&self) -> Result<Vec<RelayUrl>> {
        self.relays
            .iter()
            .map(|raw| {
                let url: RelayUrl = raw
                    .parse()
                    .with_context(|| format!("relay {raw:?} is not a URL"))?;
                if !matches!(url.scheme(), "https" | "http") {
                    bail!("relay {raw:?} must be an https:// URL");
                }
                Ok(url)
            })
            .collect()
    }

    /// The proxy to use given this environment, if any.
    pub fn proxy_url(&self, env: impl Fn(&str) -> Option<String>) -> Result<Option<url::Url>> {
        match &self.proxy {
            Proxy::None => Ok(None),
            Proxy::Url(url) => Ok(Some(url.clone())),
            Proxy::Env => {
                for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                    if let Some(value) = env(name).filter(|value| !value.trim().is_empty()) {
                        let url = url::Url::parse(value.trim())
                            .with_context(|| format!("{name}={value:?} is not a URL"))?;
                        return Ok(Some(url));
                    }
                }
                Ok(None)
            }
        }
    }

    fn extra_roots(&self) -> Result<Vec<CertificateDer<'static>>> {
        let mut roots = Vec::new();
        for path in &self.extra_ca_roots {
            let before = roots.len();
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("failed to read CA roots from {}", path.display()))?
            {
                roots.push(
                    cert.with_context(|| {
                        format!("{} holds a damaged certificate", path.display())
                    })?,
                );
            }
            if roots.len() == before {
                bail!("{} holds no certificates", path.display());
            }
        }
        Ok(roots)
    }

    /// Apply these settings to an endpoint builder.
    pub fn apply(&self, mut builder: Builder) -> Result<Builder> {
        let relays = self.relay_urls()?;
        if !relays.is_empty() {
            builder =
                builder.relay_mode(RelayMode::Custom(relays.into_iter().collect::<RelayMap>()));
        }
        if let Some(proxy) = self.proxy_url(|name| std::env::var(name).ok())? {
            builder = builder.proxy_url(proxy);
        }
        let roots = self.extra_roots()?;
        if !roots.is_empty() {
            builder =
                builder.ca_tls_config(iroh::tls::CaTlsConfig::embedded().with_extra_roots(roots));
        }
        if let Discovery::Pkarr(url) = &self.discovery {
            builder = builder
                .clear_address_lookup()
                .address_lookup(
                    PkarrPublisher::builder(url.clone()).addr_filter(AddrFilter::unfiltered()),
                )
                .address_lookup(PkarrResolver::builder(url.clone()));
        }
        Ok(builder)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn parse(text: &str) -> Result<NetworkConfig> {
        let config: NetworkConfig = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn defaults_are_n0_relays_and_the_environment_proxy() {
        let config = parse("").unwrap();
        assert!(config.is_default());
        assert_eq!(toml::to_string(&config).unwrap(), "");
    }

    #[test]
    fn parses_and_round_trips_every_setting() {
        let config = parse(
            "relays = [\"https://relay.example.com\"]\nproxy = \"http://proxy.local:3128\"\nextra_ca_roots = [\"/etc/ssl/proxy.pem\"]\n",
        )
        .unwrap();
        assert_eq!(config.relays.len(), 1);
        assert_eq!(
            config.proxy,
            Proxy::Url("http://proxy.local:3128".parse().unwrap())
        );
        let back = parse(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(back, config);
        assert_eq!(parse("proxy = \"none\"").unwrap().proxy, Proxy::None);
        let custom = parse("discovery = \"http://127.0.0.1:9/pkarr\"").unwrap();
        assert_eq!(
            custom.discovery,
            Discovery::Pkarr("http://127.0.0.1:9/pkarr".parse().unwrap())
        );
        assert_eq!(parse(&toml::to_string(&custom).unwrap()).unwrap(), custom);
        assert!(parse("discovery = \"n0\"").unwrap().is_default());
    }

    #[test]
    fn rejects_bad_values() {
        for (text, expected) in [
            ("relays = [\"not a url\"]", "not a URL"),
            (
                "relays = [\"ftp://relay.example.com\"]",
                "must be an https:// URL",
            ),
            ("proxy = \"socks5://x:1\"", "http:// or https://"),
            ("proxy = \"maybe\"", "or a URL"),
            ("prxy = \"none\"", "unknown field"),
            ("discovery = \"dns\"", "pkarr relay URL"),
        ] {
            let error = format!("{:#}", parse(text).unwrap_err());
            assert!(error.contains(expected), "{text}: {error}");
        }
    }

    #[test]
    fn env_proxy_prefers_https_then_http_in_either_case() {
        let config = NetworkConfig::default();
        let env = |pairs: &[(&str, &str)]| {
            let map: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |name: &str| map.get(name).cloned()
        };
        assert_eq!(config.proxy_url(env(&[])).unwrap(), None);
        assert_eq!(
            config
                .proxy_url(env(&[
                    ("http_proxy", "http://a:1"),
                    ("HTTPS_PROXY", "http://b:2")
                ]))
                .unwrap(),
            Some("http://b:2".parse().unwrap())
        );
        assert_eq!(
            config
                .proxy_url(env(&[("http_proxy", "http://a:1")]))
                .unwrap(),
            Some("http://a:1".parse().unwrap())
        );
        assert_eq!(
            config.proxy_url(env(&[("HTTPS_PROXY", "  ")])).unwrap(),
            None
        );
        assert!(config.proxy_url(env(&[("HTTPS_PROXY", "nope")])).is_err());
        let none = NetworkConfig {
            proxy: Proxy::None,
            ..NetworkConfig::default()
        };
        assert_eq!(
            none.proxy_url(env(&[("HTTPS_PROXY", "http://b:2")]))
                .unwrap(),
            None
        );
    }

    #[test]
    fn extra_roots_must_hold_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let config = NetworkConfig {
            extra_ca_roots: vec![empty],
            ..NetworkConfig::default()
        };
        assert!(format!("{:#}", config.extra_roots().unwrap_err()).contains("no certificates"));

        let cert = rcgen::generate_simple_self_signed(vec!["proxy.local".into()]).unwrap();
        let good = dir.path().join("proxy.pem");
        std::fs::write(&good, cert.cert.pem()).unwrap();
        let config = NetworkConfig {
            extra_ca_roots: vec![good],
            ..NetworkConfig::default()
        };
        assert_eq!(config.extra_roots().unwrap().len(), 1);
    }
}
