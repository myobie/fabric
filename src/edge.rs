//! `fabric edge`: an HTTP ingress on this machine that forwards requests to
//! services on other fabric peers.
//!
//! The edge listens on loopback only. Making it public is a job for whatever
//! you put in front of it: `cloudflared`, Tailscale Funnel or Caddy. Each route
//! has its own secret in the path, so the public URL for a route looks like
//! `https://<host>/s/<secret>/<route>/...`; everything after the route name is
//! forwarded to the peer's service unchanged, as plain HTTP.
//!
//! ```toml
//! [edge]
//! listen = "127.0.0.1:8790"
//!
//! [[edge.route]]
//! name = "tools"
//! peer = "workbench"            # a peer name or node id
//! service = "mcp-gateway"    # an exposed service on that peer
//! secret = "<64 hex chars>"
//! ```
//!
//! The edge is an ordinary peer: the target must grant this machine the
//! service, like any dial. Secrets never appear in logs.

use std::net::SocketAddr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// The path segment every route URL starts with.
pub const SECRET_PREFIX: &str = "s";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    /// Where the edge listens. Loopback only. No edge runs without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, rename = "route", skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<EdgeRoute>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRoute {
    pub name: String,
    pub peer: String,
    pub service: String,
    pub secret: String,
}

impl std::fmt::Debug for EdgeRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeRoute")
            .field("name", &self.name)
            .field("peer", &self.peer)
            .field("service", &self.service)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl EdgeRoute {
    /// The path a client uses for this route, without a host.
    pub fn path(&self) -> String {
        format!("/{SECRET_PREFIX}/{}/{}", self.secret, self.name)
    }
}

/// A new random route secret: 32 bytes, hex.
pub fn new_secret() -> String {
    data_encoding::HEXLOWER.encode(&rand::random::<[u8; 32]>())
}

fn valid_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

impl EdgeConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(listen) = self.listen
            && !listen.ip().is_loopback()
        {
            bail!(
                "edge listen address {listen} is not loopback; put cloudflared, Tailscale Funnel or Caddy in front to make it public"
            );
        }
        let mut names = std::collections::HashSet::new();
        for route in &self.routes {
            if !valid_segment(&route.name) {
                bail!(
                    "edge route name {:?}: use letters, digits, - and _",
                    route.name
                );
            }
            if !names.insert(route.name.as_str()) {
                bail!("two edge routes are named {:?}", route.name);
            }
            if route.secret.len() < 32 || !route.secret.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!(
                    "edge route {:?}: the secret must be at least 32 hex characters",
                    route.name
                );
            }
            if route.peer.is_empty() || route.service.is_empty() {
                bail!("edge route {:?} needs a peer and a service", route.name);
            }
        }
        Ok(())
    }

    /// Which route a request path belongs to, and the path to forward.
    ///
    /// `/s/<secret>/<name>/rest?query` → (route, `/rest?query`). Anything that
    /// does not match a route exactly, secret included, is `None`, and the
    /// caller answers 404 without saying why.
    pub fn route_for<'a>(&'a self, path_and_query: &str) -> Option<(&'a EdgeRoute, String)> {
        let rest = path_and_query.strip_prefix('/')?;
        let rest = rest.strip_prefix(SECRET_PREFIX)?.strip_prefix('/')?;
        let (secret, rest) = rest.split_once('/').unwrap_or((rest, ""));
        let (name, tail) = match rest.find(['/', '?']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        let route = self.routes.iter().find(|route| route.name == name)?;
        if !constant_time_eq(secret.as_bytes(), route.secret.as_bytes()) {
            return None;
        }
        let forwarded = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_string()
        };
        Some((route, forwarded))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> EdgeConfig {
        EdgeConfig {
            listen: Some("127.0.0.1:8790".parse().unwrap()),
            routes: vec![EdgeRoute {
                name: "tools".into(),
                peer: "workbench".into(),
                service: "mcp-gateway".into(),
                secret: "a".repeat(64),
            }],
        }
    }

    #[test]
    fn routes_match_secret_and_name_and_forward_the_rest() {
        let config = config();
        let secret = "a".repeat(64);
        for (path, forwarded) in [
            (format!("/s/{secret}/tools"), "/"),
            (format!("/s/{secret}/tools/"), "/"),
            (format!("/s/{secret}/tools/mcp"), "/mcp"),
            (format!("/s/{secret}/tools/mcp?x=1&y=2"), "/mcp?x=1&y=2"),
            (format!("/s/{secret}/tools?x=1"), "/?x=1"),
        ] {
            let (route, rest) = config.route_for(&path).unwrap_or_else(|| panic!("{path}"));
            assert_eq!(route.name, "tools");
            assert_eq!(rest, forwarded, "{path}");
        }
    }

    #[test]
    fn anything_else_matches_nothing() {
        let config = config();
        let secret = "a".repeat(64);
        for path in [
            "/".to_string(),
            "/s".to_string(),
            format!("/s/{secret}"),
            format!("/s/{secret}/other/mcp"),
            format!("/s/{}/tools/mcp", "b".repeat(64)),
            format!("/s/{}/tools/mcp", "a".repeat(63)),
            format!("/x/{secret}/tools/mcp"),
            format!("/s/{secret}/toolsx/mcp"),
        ] {
            assert!(config.route_for(&path).is_none(), "{path} should not match");
        }
    }

    #[test]
    fn validation_keeps_the_edge_on_loopback_with_strong_secrets() {
        config().validate().unwrap();
        for (edit, expected) in [
            (
                Box::new(|c: &mut EdgeConfig| c.listen = Some("0.0.0.0:8790".parse().unwrap()))
                    as Box<dyn Fn(&mut EdgeConfig)>,
                "not loopback",
            ),
            (
                Box::new(|c: &mut EdgeConfig| c.routes[0].secret = "abc".into()),
                "32 hex",
            ),
            (
                Box::new(|c: &mut EdgeConfig| c.routes[0].name = "a/b".into()),
                "letters, digits",
            ),
            (
                Box::new(|c: &mut EdgeConfig| {
                    let again = c.routes[0].clone();
                    c.routes.push(again)
                }),
                "two edge routes",
            ),
        ] {
            let mut config = config();
            edit(&mut config);
            let error = config.validate().unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn secrets_stay_out_of_debug_output_and_new_ones_are_valid() {
        let secret = new_secret();
        assert_eq!(secret.len(), 64);
        let route = EdgeRoute {
            name: "t".into(),
            peer: "p".into(),
            service: "s".into(),
            secret: secret.clone(),
        };
        assert!(!format!("{route:?}").contains(&secret));
        assert!(route.path().contains(&secret));
    }

    #[test]
    fn saving_routes_makes_config_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = crate::config::FabricHome::new(dir.path());
        home.prepare().unwrap();
        let mut config = crate::config::FabricConfig::load(&home).unwrap();
        config.save(&home).unwrap();
        std::fs::set_permissions(home.config_path(), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        *config.edge_mut() = self::tests::config();
        config.save(&home).unwrap();
        let mode = std::fs::metadata(home.config_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn round_trips_through_toml() {
        let text = toml::to_string(&config()).unwrap();
        assert!(text.contains("[[route]]"), "{text}");
        let back: EdgeConfig = toml::from_str(&text).unwrap();
        assert_eq!(back, config());
    }
}
