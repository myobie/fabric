//! The members this machine has admitted: which node proved which key, and
//! when it was last seen. Runtime state, written atomically, never edited by
//! hand. Grants are never stored here; they come from the key's rule at the
//! time of each request.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use iroh::{EndpointId, PublicKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::rules::{TrustRules, rfc3339_option};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub node: EndpointId,
    pub key: PublicKey,
    #[serde(with = "rfc3339")]
    pub admitted_at: OffsetDateTime,
    #[serde(with = "rfc3339")]
    pub last_seen: OffsetDateTime,
}

/// Why an admission was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// This machine has no live rule for the key.
    KeyNotAccepted,
    /// The key's `max_members` live members are already admitted.
    KeyFull { max: u32 },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::KeyNotAccepted => write!(f, "this machine does not accept that key"),
            Refusal::KeyFull { max } => write!(f, "that key already has its {max} members"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Members {
    #[serde(default, rename = "member")]
    members: Vec<Member>,
}

impl Members {
    pub fn all(&self) -> &[Member] {
        &self.members
    }

    pub fn get(&self, node: &EndpointId) -> Option<&Member> {
        self.members.iter().find(|member| member.node == *node)
    }

    /// The key that admitted `node`, if it is a member.
    pub fn key_of(&self, node: &EndpointId) -> Option<&PublicKey> {
        self.get(node).map(|member| &member.key)
    }

    /// Members of `key` that are not past its `ephemeral_after` at `now`.
    pub fn live_members_of<'a>(
        &'a self,
        key: &'a PublicKey,
        rules: &'a TrustRules,
        now: OffsetDateTime,
    ) -> impl Iterator<Item = &'a Member> + 'a {
        let idle_limit = rules
            .rule_for(&super::Subject::Key(*key))
            .and_then(|rule| rule.ephemeral_after);
        self.members.iter().filter(move |member| {
            member.key == *key && idle_limit.is_none_or(|limit| !idle_past(member, limit, now))
        })
    }

    /// Record that `node` proved `key` at `now`, if the rules allow it.
    /// A member that proves a different key moves to it.
    pub fn admit(
        &mut self,
        node: EndpointId,
        key: PublicKey,
        rules: &TrustRules,
        now: OffsetDateTime,
    ) -> Result<&Member, Refusal> {
        let rule = rules
            .live_key_rule(&key, now)
            .ok_or(Refusal::KeyNotAccepted)?;
        let already = self.get(&node).is_some_and(|member| member.key == key);
        if !already
            && let Some(max) = rule.max_members
            && self.live_members_of(&key, rules, now).count() >= max as usize
        {
            return Err(Refusal::KeyFull { max });
        }
        let index = match self.members.iter().position(|member| member.node == node) {
            Some(index) => {
                let member = &mut self.members[index];
                if member.key != key {
                    member.key = key;
                    member.admitted_at = now;
                }
                member.last_seen = now;
                index
            }
            None => {
                self.members.push(Member {
                    node,
                    key,
                    admitted_at: now,
                    last_seen: now,
                });
                self.members.len() - 1
            }
        };
        Ok(&self.members[index])
    }

    /// Note that `node` was seen at `now`. Returns whether it is a member.
    pub fn touch(&mut self, node: &EndpointId, now: OffsetDateTime) -> bool {
        match self.members.iter_mut().find(|member| member.node == *node) {
            Some(member) => {
                member.last_seen = member.last_seen.max(now);
                true
            }
            None => false,
        }
    }

    /// Drop members idle past their key's `ephemeral_after`. Members whose key
    /// rule is gone are kept (they grant nothing) unless `drop_orphans`.
    /// Returns how many were removed.
    pub fn prune(&mut self, rules: &TrustRules, now: OffsetDateTime, drop_orphans: bool) -> usize {
        let before = self.members.len();
        self.members.retain(
            |member| match rules.rule_for(&super::Subject::Key(member.key)) {
                Some(rule) => rule
                    .ephemeral_after
                    .is_none_or(|limit| !idle_past(member, limit, now)),
                None => !drop_orphans,
            },
        );
        before - self.members.len()
    }

    pub fn remove(&mut self, node: &EndpointId) -> bool {
        let before = self.members.len();
        self.members.retain(|member| member.node != *node);
        before != self.members.len()
    }
}

fn idle_past(member: &Member, limit: std::time::Duration, now: OffsetDateTime) -> bool {
    let limit = time::Duration::try_from(limit).unwrap_or(time::Duration::MAX);
    now - member.last_seen >= limit
}

/// Where the member list is kept, and how it is read and written.
#[derive(Debug, Clone)]
pub struct MemberStore {
    path: PathBuf,
}

impl MemberStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Members> {
        match fs::read_to_string(&self.path) {
            Ok(raw) => toml::from_str(&raw)
                .with_context(|| format!("failed to parse {}", self.path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Members::default()),
            Err(error) => {
                Err(error).with_context(|| format!("failed to read {}", self.path.display()))
            }
        }
    }

    pub fn save(&self, members: &Members) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let text = format!(
            "# Written by fabric: members admitted by an admission key. Do not edit.\n{}",
            toml::to_string(members)?
        );
        crate::config::write_atomic(&self.path, text.as_bytes())
    }
}

mod rfc3339 {
    use serde::{Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S: Serializer>(
        value: &OffsetDateTime,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        super::rfc3339_option::serialize(&Some(*value), serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OffsetDateTime, D::Error> {
        super::rfc3339_option::deserialize(deserializer)?
            .ok_or_else(|| serde::de::Error::custom("missing time"))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::SecretKey;
    use time::format_description::well_known::Rfc3339;

    use super::*;
    use crate::trust::{Subject, TrustRule};

    fn id() -> PublicKey {
        SecretKey::generate().public()
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::parse("2026-11-26T12:00:00Z", &Rfc3339).unwrap()
    }

    fn rules_with(key: PublicKey, edit: impl FnOnce(&mut TrustRule)) -> TrustRules {
        let mut rule = TrustRule::new(Subject::Key(key));
        rule.allow = vec!["plugin:smalltalk".into()];
        edit(&mut rule);
        TrustRules::new(vec![rule]).unwrap()
    }

    #[test]
    fn admits_only_for_an_accepted_live_key() {
        let (key, node) = (id(), id());
        let mut members = Members::default();
        assert_eq!(
            members
                .admit(node, id(), &rules_with(key, |_| {}), now())
                .unwrap_err(),
            Refusal::KeyNotAccepted
        );
        let expired = rules_with(key, |rule| rule.expires = Some(now()));
        assert_eq!(
            members.admit(node, key, &expired, now()).unwrap_err(),
            Refusal::KeyNotAccepted
        );
        let rules = rules_with(key, |_| {});
        members.admit(node, key, &rules, now()).unwrap();
        assert_eq!(members.key_of(&node), Some(&key));
    }

    #[test]
    fn max_members_counts_only_live_members_and_lets_existing_ones_back() {
        let key = id();
        let rules = rules_with(key, |rule| {
            rule.max_members = Some(2);
            rule.ephemeral_after = Some(Duration::from_secs(3600));
        });
        let mut members = Members::default();
        let (a, b, c) = (id(), id(), id());
        members.admit(a, key, &rules, now()).unwrap();
        members.admit(b, key, &rules, now()).unwrap();
        assert_eq!(
            members.admit(c, key, &rules, now()).unwrap_err(),
            Refusal::KeyFull { max: 2 }
        );
        members.admit(a, key, &rules, now()).unwrap();

        let later = now() + time::Duration::hours(2);
        members.admit(b, key, &rules, later).unwrap();
        members.admit(c, key, &rules, later).unwrap();
        assert_eq!(members.live_members_of(&key, &rules, later).count(), 2);
    }

    #[test]
    fn a_member_moves_to_the_last_key_it_proved() {
        let (k1, k2, node) = (id(), id(), id());
        let mut r1 = TrustRule::new(Subject::Key(k1));
        r1.allow = vec!["dial:a".into()];
        let mut r2 = TrustRule::new(Subject::Key(k2));
        r2.allow = vec!["dial:b".into()];
        let rules = TrustRules::new(vec![r1, r2]).unwrap();
        let mut members = Members::default();
        members.admit(node, k1, &rules, now()).unwrap();
        let later = now() + time::Duration::minutes(5);
        let member = members.admit(node, k2, &rules, later).unwrap();
        assert_eq!(member.key, k2);
        assert_eq!(member.admitted_at, later);
        assert_eq!(members.all().len(), 1);
    }

    #[test]
    fn prune_drops_idle_members_and_optionally_orphans() {
        let (key, orphan_key) = (id(), id());
        let rules = rules_with(key, |rule| {
            rule.ephemeral_after = Some(Duration::from_secs(60))
        });
        let mut members = Members::default();
        let (fresh, idle) = (id(), id());
        members.admit(idle, key, &rules, now()).unwrap();
        members.admit(fresh, key, &rules, now()).unwrap();
        let later = now() + time::Duration::seconds(90);
        assert!(members.touch(&fresh, later));
        members.members.push(Member {
            node: id(),
            key: orphan_key,
            admitted_at: now(),
            last_seen: now(),
        });

        assert_eq!(members.prune(&rules, later, false), 1);
        assert!(members.get(&idle).is_none());
        assert!(members.get(&fresh).is_some());
        assert_eq!(members.all().len(), 2);
        assert_eq!(members.prune(&rules, later, true), 1);
        assert_eq!(members.all().len(), 1);
    }

    #[test]
    fn touch_never_moves_last_seen_backwards() {
        let (key, node) = (id(), id());
        let rules = rules_with(key, |_| {});
        let mut members = Members::default();
        members.admit(node, key, &rules, now()).unwrap();
        assert!(members.touch(&node, now() - time::Duration::hours(1)));
        assert_eq!(members.get(&node).unwrap().last_seen, now());
        assert!(!members.touch(&id(), now()));
    }

    #[test]
    fn the_store_round_trips_and_treats_missing_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = MemberStore::new(dir.path().join("state/trust-members.toml"));
        assert_eq!(store.load().unwrap(), Members::default());
        let (key, node) = (id(), id());
        let mut members = Members::default();
        members
            .admit(node, key, &rules_with(key, |_| {}), now())
            .unwrap();
        store.save(&members).unwrap();
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.starts_with("# Written by fabric"), "{text}");
        assert!(text.contains("[[member]]"), "{text}");
        assert_eq!(store.load().unwrap(), members);
    }
}
