//! `[[trust]]` rules: who may do what on this machine.
//!
//! A rule names a subject, either the holders of an admission key or one node,
//! and lists the services it allows or denies. The decision for a request is
//! made in exactly one place, [`TrustRules::decide`], and follows the table in
//! docs/trust.md: deny always wins, grants add up, and a member whose key rule
//! is gone or expired is not trusted at all.

use std::{collections::HashSet, fmt, str::FromStr, time::Duration};

use anyhow::{Context, Result, bail};
use iroh::{EndpointAddr, EndpointId, PublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

/// What a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subject {
    /// Every node admitted by proving it holds this admission key.
    Key(PublicKey),
    /// One node.
    Node(EndpointId),
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Key(key) => write!(f, "key:{key}"),
            Subject::Node(node) => write!(f, "node:{node}"),
        }
    }
}

impl FromStr for Subject {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        let (kind, id) = raw
            .split_once(':')
            .with_context(|| format!("{raw:?} is not key:<id> or node:<id>"))?;
        let parsed: PublicKey = id
            .parse()
            .with_context(|| format!("{raw:?} does not carry a valid key"))?;
        match kind {
            "key" => Ok(Subject::Key(parsed)),
            "node" => Ok(Subject::Node(parsed)),
            other => bail!("{raw:?}: unknown subject kind {other:?}; use key: or node:"),
        }
    }
}

impl Serialize for Subject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Subject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// The service name that, in `deny`, means every service.
pub const EVERYTHING: &str = "*";

fn is_false(value: &bool) -> bool {
    !*value
}

/// One `[[trust]]` entry, as written in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRule {
    pub who: Subject,
    /// A label for people. Policy never keys on it. On a node rule it is also
    /// the name commands accept for the peer, so node rule names are unique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Node rules only: where to dial the node, when discovery should not be
    /// asked. Mainly for deterministic tests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<EndpointAddr>,
    /// Node rules only: the node is expected to disconnect and return, such as
    /// a laptop. Its absence is normal and must not drive failure recovery.
    #[serde(default, skip_serializing_if = "is_false")]
    pub roaming: bool,
    /// Node rules only: this machine may dial the node, and the node may never
    /// use anything here, nor connect here at all, whatever `allow` says. For a
    /// host that runs code this machine does not trust, such as a CI runner.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dial_only: bool,
    /// Node rules only: the node only ever connects to this machine, such as a
    /// phone. It is served under its grants; this machine never dials, probes
    /// or announces to it. The opposite of `dial_only`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inbound_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    /// After this instant the key admits nobody and its members are not
    /// trusted. Key rules only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "rfc3339_option"
    )]
    pub expires: Option<OffsetDateTime>,
    /// Forget members not seen for this long. Key rules only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "duration_option"
    )]
    pub ephemeral_after: Option<Duration>,
    /// Refuse new admissions once this many members are live. Key rules only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_members: Option<u32>,
}

impl TrustRule {
    pub fn new(who: Subject) -> Self {
        Self {
            who,
            name: None,
            addr: None,
            roaming: false,
            dial_only: false,
            inbound_only: false,
            allow: Vec::new(),
            deny: Vec::new(),
            expires: None,
            ephemeral_after: None,
            max_members: None,
        }
    }

    /// Is this key rule past its expiry at `now`? Node rules never expire.
    pub fn expired(&self, now: OffsetDateTime) -> bool {
        self.expires.is_some_and(|expires| now >= expires)
    }

    fn validate(&self) -> Result<()> {
        if let Some(name) = &self.name
            && name.trim().is_empty()
        {
            bail!("trust rule for {}: name cannot be empty", self.who);
        }
        match self.who {
            Subject::Key(_) => {
                let node_only = [
                    ("addr", self.addr.is_some()),
                    ("roaming", self.roaming),
                    ("dial_only", self.dial_only),
                    ("inbound_only", self.inbound_only),
                ];
                if let Some((field, _)) = node_only.iter().find(|(_, set)| *set) {
                    bail!(
                        "trust rule for {}: {field} only applies to node: rules",
                        self.who
                    );
                }
            }
            Subject::Node(node) => {
                if let Some(addr) = &self.addr
                    && addr.id != node
                {
                    bail!("address hint for {node} points at {}", addr.id);
                }
                if self.dial_only && self.inbound_only {
                    bail!(
                        "trust rule for {}: dial_only and inbound_only are opposite directions",
                        self.who
                    );
                }
            }
        }
        if let Subject::Node(_) = self.who {
            let key_only = [
                ("expires", self.expires.is_some()),
                ("ephemeral_after", self.ephemeral_after.is_some()),
                ("max_members", self.max_members.is_some()),
            ];
            if let Some((field, _)) = key_only.iter().find(|(_, set)| *set) {
                bail!(
                    "trust rule for {}: {field} only applies to key: rules",
                    self.who
                );
            }
        }
        for service in self.allow.iter().chain(&self.deny) {
            validate_service_name(service, &self.who)?;
        }
        if self.allow.iter().any(|service| service == EVERYTHING) {
            bail!(
                "trust rule for {}: \"*\" is only allowed in deny; list each service to allow",
                self.who
            );
        }
        if self.max_members == Some(0) {
            bail!(
                "trust rule for {}: max_members must be at least 1",
                self.who
            );
        }
        Ok(())
    }
}

fn validate_service_name(service: &str, who: &Subject) -> Result<()> {
    if service == EVERYTHING {
        return Ok(());
    }
    let valid = !service.is_empty()
        && service.len() <= 64
        && service
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte));
    if !valid {
        bail!("trust rule for {who}: {service:?} is not a service name");
    }
    Ok(())
}

/// The outcome of asking whether a node may use a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Permitted,
    /// A rule denied it. Wins over any grant.
    Denied {
        by: Subject,
    },
    /// Some rule applies to the node, but none allows this service.
    NotPermitted,
    /// No rule applies to the node at all.
    NotTrusted,
}

/// Every `[[trust]]` rule on this machine, validated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustRules {
    rules: Vec<TrustRule>,
}

impl TrustRules {
    pub fn new(rules: Vec<TrustRule>) -> Result<Self> {
        let mut seen = HashSet::new();
        let mut names = HashSet::new();
        for rule in &rules {
            rule.validate()?;
            if !seen.insert(rule.who) {
                bail!("two trust rules name {}; merge them into one", rule.who);
            }
            if let (Subject::Node(_), Some(name)) = (rule.who, &rule.name)
                && !names.insert(name.as_str())
            {
                bail!("duplicate peer name {name:?}");
            }
        }
        Ok(Self { rules })
    }

    pub fn rules(&self) -> &[TrustRule] {
        &self.rules
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rule_for(&self, who: &Subject) -> Option<&TrustRule> {
        self.rules.iter().find(|rule| rule.who == *who)
    }

    /// The rule for admission key `key`, if one exists and is live at `now`.
    pub fn live_key_rule(&self, key: &PublicKey, now: OffsetDateTime) -> Option<&TrustRule> {
        self.rule_for(&Subject::Key(*key))
            .filter(|rule| !rule.expired(now))
    }

    /// Admission keys this machine accepts at `now`.
    pub fn accepted_keys(&self, now: OffsetDateTime) -> Vec<PublicKey> {
        self.rules
            .iter()
            .filter_map(|rule| match rule.who {
                Subject::Key(key) if !rule.expired(now) => Some(key),
                _ => None,
            })
            .collect()
    }

    /// Does any rule let `node` in at all?
    pub fn trusts(
        &self,
        node: &EndpointId,
        admitted_by: Option<&PublicKey>,
        now: OffsetDateTime,
    ) -> bool {
        let rules = self.applicable(node, admitted_by, now);
        !rules.is_empty()
            && !rules
                .iter()
                .any(|rule| rule.deny.iter().any(|s| s == EVERYTHING))
    }

    /// May `node`, admitted by `admitted_by` if it is a member, use `service`?
    /// The only place this question is answered.
    pub fn decide(
        &self,
        node: &EndpointId,
        admitted_by: Option<&PublicKey>,
        service: &str,
        now: OffsetDateTime,
    ) -> Decision {
        let rules = self.applicable(node, admitted_by, now);
        if rules.is_empty() {
            return Decision::NotTrusted;
        }
        if let Some(rule) = rules
            .iter()
            .find(|rule| rule.deny.iter().any(|s| s == service || s == EVERYTHING))
        {
            return Decision::Denied { by: rule.who };
        }
        if rules
            .iter()
            .any(|rule| rule.allow.iter().any(|s| s == service))
        {
            return Decision::Permitted;
        }
        Decision::NotPermitted
    }

    /// The services `node` may use: every grant from the rules that apply,
    /// unless a rule denies everything. Services denied by name are removed.
    pub fn grants(
        &self,
        node: &EndpointId,
        admitted_by: Option<&PublicKey>,
        now: OffsetDateTime,
    ) -> Vec<String> {
        let rules = self.applicable(node, admitted_by, now);
        if rules
            .iter()
            .any(|rule| rule.deny.iter().any(|s| s == EVERYTHING))
        {
            return Vec::new();
        }
        let denied: HashSet<&str> = rules
            .iter()
            .flat_map(|rule| rule.deny.iter().map(String::as_str))
            .collect();
        let mut grants: Vec<String> = Vec::new();
        for service in rules.iter().flat_map(|rule| &rule.allow) {
            if !denied.contains(service.as_str()) && !grants.contains(service) {
                grants.push(service.clone());
            }
        }
        grants
    }

    fn applicable(
        &self,
        node: &EndpointId,
        admitted_by: Option<&PublicKey>,
        now: OffsetDateTime,
    ) -> Vec<&TrustRule> {
        let mut rules = Vec::with_capacity(2);
        if let Some(rule) = self.rule_for(&Subject::Node(*node)) {
            if rule.dial_only {
                // Dialled from here, never let in or granted anything.
                return Vec::new();
            }
            rules.push(rule);
        }
        if let Some(key) = admitted_by
            && let Some(rule) = self.live_key_rule(key, now)
        {
            rules.push(rule);
        }
        rules
    }

    /// Add a rule, or replace the one with the same subject.
    pub fn upsert(&mut self, rule: TrustRule) -> Result<()> {
        let mut rules = self.rules.clone();
        match rules.iter_mut().find(|existing| existing.who == rule.who) {
            Some(existing) => *existing = rule,
            None => rules.push(rule),
        }
        *self = Self::new(rules)?;
        Ok(())
    }

    /// Remove the rule for `who`. Returns whether there was one.
    pub fn remove(&mut self, who: &Subject) -> bool {
        let before = self.rules.len();
        self.rules.retain(|rule| rule.who != *who);
        self.rules.len() != before
    }
}

/// Parse a duration written like `90s`, `30m`, `24h` or `7d`.
pub fn parse_duration(raw: &str) -> Result<Duration> {
    let raw = raw.trim();
    let split = raw
        .find(|c: char| !c.is_ascii_digit())
        .with_context(|| format!("{raw:?}: a duration needs a unit: s, m, h or d"))?;
    let (number, unit) = raw.split_at(split);
    let number: u64 = number
        .parse()
        .with_context(|| format!("{raw:?} does not start with a number"))?;
    let seconds = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => bail!("{raw:?}: unknown unit {unit:?}; use s, m, h or d"),
    };
    if number == 0 {
        bail!("{raw:?}: a duration must be longer than zero");
    }
    number
        .checked_mul(seconds)
        .map(Duration::from_secs)
        .with_context(|| format!("{raw:?} is too long"))
}

/// Write a duration back in the largest unit that divides it exactly.
pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60)] {
        if seconds.is_multiple_of(size) {
            return format!("{}{unit}", seconds / size);
        }
    }
    format!("{seconds}s")
}

pub(crate) mod rfc3339_option {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};

    pub fn serialize<S: Serializer>(
        value: &Option<OffsetDateTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(at) => {
                serializer.serialize_str(&at.format(&Rfc3339).map_err(serde::ser::Error::custom)?)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|raw| OffsetDateTime::parse(&raw, &Rfc3339).map_err(serde::de::Error::custom))
            .transpose()
    }
}

mod duration_option {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Duration>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(duration) => serializer.serialize_str(&super::format_duration(*duration)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Duration>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|raw| super::parse_duration(&raw).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use time::format_description::well_known::Rfc3339;

    use super::*;

    fn id() -> PublicKey {
        SecretKey::generate().public()
    }

    #[derive(Deserialize)]
    struct File {
        #[serde(default)]
        trust: Vec<TrustRule>,
    }

    fn parse(toml_text: &str) -> Result<TrustRules> {
        let file: File = toml::from_str(toml_text)?;
        TrustRules::new(file.trust)
    }

    fn at(raw: &str) -> OffsetDateTime {
        OffsetDateTime::parse(raw, &Rfc3339).unwrap()
    }

    fn now() -> OffsetDateTime {
        at("2026-11-26T12:00:00Z")
    }

    fn rule(who: Subject, allow: &[&str], deny: &[&str]) -> TrustRule {
        TrustRule {
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            ..TrustRule::new(who)
        }
    }

    #[test]
    fn parses_the_documented_example() {
        let (fleet, cloud, main, bad) = (id(), id(), id(), id());
        let rules = parse(&format!(
            r#"
            [[trust]]
            who = "key:{fleet}"
            name = "fleet"
            allow = ["smalltalk", "mcp", "send-file"]

            [[trust]]
            who = "key:{cloud}"
            name = "cloud"
            allow = ["smalltalk"]
            expires = "2026-12-31T00:00:00Z"
            ephemeral_after = "24h"
            max_members = 20

            [[trust]]
            who = "node:{main}"
            allow = ["shell", "exec"]

            [[trust]]
            who = "node:{bad}"
            deny = ["*"]
            "#
        ))
        .unwrap();
        assert_eq!(rules.rules().len(), 4);
        let cloud_rule = rules.rule_for(&Subject::Key(cloud)).unwrap();
        assert_eq!(
            cloud_rule.ephemeral_after,
            Some(Duration::from_secs(86_400))
        );
        assert_eq!(cloud_rule.max_members, Some(20));
        assert_eq!(cloud_rule.expires, Some(at("2026-12-31T00:00:00Z")));
    }

    #[test]
    fn round_trips_through_toml() {
        let rule = TrustRule {
            name: Some("cloud".into()),
            allow: vec!["smalltalk".into()],
            expires: Some(at("2026-12-31T00:00:00Z")),
            ephemeral_after: Some(Duration::from_secs(90 * 60)),
            max_members: Some(3),
            ..TrustRule::new(Subject::Key(id()))
        };
        #[derive(Serialize, Deserialize)]
        struct Out {
            trust: Vec<TrustRule>,
        }
        let text = toml::to_string(&Out {
            trust: vec![rule.clone()],
        })
        .unwrap();
        assert!(text.contains("ephemeral_after = \"90m\""), "{text}");
        let back: Out = toml::from_str(&text).unwrap();
        assert_eq!(back.trust, vec![rule]);
    }

    #[test]
    fn rejects_key_only_fields_on_node_rules() {
        for field in [
            "expires = \"2026-12-31T00:00:00Z\"",
            "ephemeral_after = \"1h\"",
            "max_members = 2",
        ] {
            let error = parse(&format!("[[trust]]\nwho = \"node:{}\"\n{field}\n", id()))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("only applies to key: rules"),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn rejects_bad_input() {
        let key = id();
        let cases = [
            (
                format!("[[trust]]\nwho = \"peer:{key}\"\n"),
                "unknown subject kind",
            ),
            ("[[trust]]\nwho = \"key:nothex\"\n".to_string(), "valid key"),
            (
                format!("[[trust]]\nwho = \"key:{key}\"\nallow = [\"*\"]\n"),
                "only allowed in deny",
            ),
            (
                format!("[[trust]]\nwho = \"key:{key}\"\nallow = [\"a b\"]\n"),
                "not a service name",
            ),
            (
                format!("[[trust]]\nwho = \"key:{key}\"\nmax_members = 0\n"),
                "at least 1",
            ),
            (
                format!("[[trust]]\nwho = \"key:{key}\"\n[[trust]]\nwho = \"key:{key}\"\n"),
                "two trust rules",
            ),
            (
                format!("[[trust]]\nwho = \"key:{key}\"\nallwo = []\n"),
                "unknown field",
            ),
        ];
        for (text, expected) in cases {
            let error = format!("{:#}", parse(&text).unwrap_err());
            assert!(
                error.contains(expected),
                "expected {expected:?} in {error:?}"
            );
        }
    }

    #[test]
    fn a_member_gets_its_key_grants_and_nothing_else() {
        let (key, node) = (id(), id());
        let rules =
            TrustRules::new(vec![rule(Subject::Key(key), &["smalltalk", "mcp"], &[])]).unwrap();
        assert_eq!(
            rules.decide(&node, Some(&key), "mcp", now()),
            Decision::Permitted
        );
        assert_eq!(
            rules.decide(&node, Some(&key), "shell", now()),
            Decision::NotPermitted
        );
        assert_eq!(
            rules.decide(&node, None, "mcp", now()),
            Decision::NotTrusted
        );
        assert_eq!(
            rules.decide(&node, Some(&id()), "mcp", now()),
            Decision::NotTrusted
        );
        assert_eq!(
            rules.grants(&node, Some(&key), now()),
            vec!["smalltalk", "mcp"]
        );
    }

    #[test]
    fn grants_add_up_across_node_and_key_rules() {
        let (key, node) = (id(), id());
        let rules = TrustRules::new(vec![
            rule(Subject::Key(key), &["smalltalk"], &[]),
            rule(Subject::Node(node), &["shell"], &[]),
        ])
        .unwrap();
        assert_eq!(
            rules.decide(&node, Some(&key), "shell", now()),
            Decision::Permitted
        );
        assert_eq!(
            rules.decide(&node, Some(&key), "smalltalk", now()),
            Decision::Permitted
        );
        assert_eq!(
            rules.decide(&node, None, "smalltalk", now()),
            Decision::NotPermitted
        );
        assert_eq!(
            rules.grants(&node, Some(&key), now()),
            vec!["shell", "smalltalk"]
        );
    }

    #[test]
    fn deny_always_wins() {
        let (key, node) = (id(), id());
        let rules = TrustRules::new(vec![
            rule(Subject::Key(key), &["smalltalk", "shell"], &[]),
            rule(Subject::Node(node), &[], &["shell"]),
        ])
        .unwrap();
        assert_eq!(
            rules.decide(&node, Some(&key), "shell", now()),
            Decision::Denied {
                by: Subject::Node(node)
            }
        );
        assert_eq!(
            rules.decide(&node, Some(&key), "smalltalk", now()),
            Decision::Permitted
        );
        assert_eq!(rules.grants(&node, Some(&key), now()), vec!["smalltalk"]);
        assert!(rules.trusts(&node, Some(&key), now()));

        let everything = TrustRules::new(vec![
            rule(Subject::Key(key), &["smalltalk"], &[]),
            rule(Subject::Node(node), &["shell"], &["*"]),
        ])
        .unwrap();
        assert!(matches!(
            everything.decide(&node, Some(&key), "smalltalk", now()),
            Decision::Denied { .. }
        ));
        assert!(everything.grants(&node, Some(&key), now()).is_empty());
        assert!(!everything.trusts(&node, Some(&key), now()));
    }

    #[test]
    fn an_expired_key_trusts_nobody_but_node_rules_still_apply() {
        let (key, node) = (id(), id());
        let mut key_rule = rule(Subject::Key(key), &["smalltalk"], &[]);
        key_rule.expires = Some(now());
        let rules = TrustRules::new(vec![key_rule.clone()]).unwrap();
        assert_eq!(
            rules.decide(&node, Some(&key), "smalltalk", now()),
            Decision::NotTrusted
        );
        assert!(rules.accepted_keys(now()).is_empty());
        let before = now() - time::Duration::seconds(1);
        assert_eq!(
            rules.decide(&node, Some(&key), "smalltalk", before),
            Decision::Permitted
        );

        let with_node =
            TrustRules::new(vec![key_rule, rule(Subject::Node(node), &["shell"], &[])]).unwrap();
        assert_eq!(
            with_node.decide(&node, Some(&key), "shell", now()),
            Decision::Permitted
        );
        assert_eq!(
            with_node.decide(&node, Some(&key), "smalltalk", now()),
            Decision::NotPermitted
        );
    }

    #[test]
    fn removing_a_key_rule_removes_every_member_at_once() {
        let key = id();
        let members: Vec<_> = (0..5).map(|_| id()).collect();
        let mut rules =
            TrustRules::new(vec![rule(Subject::Key(key), &["smalltalk"], &[])]).unwrap();
        assert!(
            members
                .iter()
                .all(|node| rules.trusts(node, Some(&key), now()))
        );
        assert!(rules.remove(&Subject::Key(key)));
        assert!(
            members
                .iter()
                .all(|node| !rules.trusts(node, Some(&key), now()))
        );
        assert!(!rules.remove(&Subject::Key(key)));
    }

    #[test]
    fn upsert_replaces_by_subject_and_validates() {
        let key = id();
        let mut rules = TrustRules::default();
        rules.upsert(rule(Subject::Key(key), &["a"], &[])).unwrap();
        rules.upsert(rule(Subject::Key(key), &["b"], &[])).unwrap();
        assert_eq!(rules.rules().len(), 1);
        assert_eq!(rules.rules()[0].allow, vec!["b"]);
        assert!(rules.upsert(rule(Subject::Key(key), &["*"], &[])).is_err());
        assert_eq!(rules.rules()[0].allow, vec!["b"]);
    }

    #[test]
    fn durations_parse_and_print() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("24h").unwrap(), Duration::from_secs(86_400));
        assert_eq!(parse_duration("7d").unwrap(), Duration::from_secs(604_800));
        for bad in ["", "h", "10", "0h", "1w", "-1h", "1.5h"] {
            assert!(parse_duration(bad).is_err(), "{bad:?} should fail");
        }
        for text in ["90s", "30m", "25h", "7d"] {
            assert_eq!(format_duration(parse_duration(text).unwrap()), text);
        }
    }
}
