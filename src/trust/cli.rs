//! What the `fabric trust …` commands do, as functions over a home directory,
//! so each one is tested without a terminal. Every command writes the same
//! files a person could write by hand: `[[trust]]` rules in `peers.toml` and
//! key files in `<config>/keys/`.

use std::{str::FromStr, time::Duration};

use crate::home::FabricHome;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{HeldKey, KeyStore, Subject, TrustRule, TrustRules, parse_duration};
use crate::config::PeerBook;

/// The limits and grants a command line gives a rule.
#[derive(Debug, Clone, Default)]
pub struct RuleOptions {
    pub name: Option<String>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub expires: Option<String>,
    pub ephemeral_after: Option<String>,
    pub max_members: Option<u32>,
}

impl RuleOptions {
    fn into_rule(self, who: Subject) -> Result<TrustRule> {
        Ok(TrustRule {
            name: self.name,
            allow: self.allow,
            deny: self.deny,
            expires: self.expires.map(|raw| parse_instant(&raw)).transpose()?,
            ephemeral_after: self
                .ephemeral_after
                .map(|raw| parse_duration(&raw))
                .transpose()?,
            max_members: self.max_members,
            ..TrustRule::new(who)
        })
    }
}

/// `2026-12-31T00:00:00Z`, or a duration from now such as `30d`.
fn parse_instant(raw: &str) -> Result<OffsetDateTime> {
    if let Ok(at) = OffsetDateTime::parse(raw, &Rfc3339) {
        return Ok(at);
    }
    let after: Duration = parse_duration(raw)
        .with_context(|| format!("{raw:?} is neither an RFC 3339 time nor a duration like 30d"))?;
    Ok(OffsetDateTime::now_utc() + after)
}

/// Turn what a person typed into a subject: `key:<id>`, `node:<id>`, or the
/// name of a key this machine holds.
pub fn resolve_subject(home: &FabricHome, raw: &str) -> Result<Subject> {
    if raw.contains(':') {
        return Subject::from_str(raw);
    }
    let store = KeyStore::new(home.keys_dir());
    match store.load(raw) {
        Ok(key) => Ok(Subject::Key(key.id())),
        Err(_) => {
            bail!("{raw:?} is not key:<id>, node:<id>, or the name of a key this machine holds")
        }
    }
}

fn edit_rules(
    home: &FabricHome,
    edit: impl FnOnce(&mut TrustRules) -> Result<()>,
) -> Result<PeerBook> {
    let mut book = PeerBook::load(home)?;
    let mut rules = book.trust().clone();
    edit(&mut rules)?;
    book.set_trust(rules);
    book.save(home)?;
    Ok(book)
}

/// `fabric trust add WHO …`: add a rule, or replace the one for WHO.
///
/// A node rule keeps what `fabric add` set on it (address hint, roaming, the
/// dial direction): a rule edit changes grants, not how the node is reached.
pub fn add_rule(home: &FabricHome, who: &str, options: RuleOptions) -> Result<TrustRule> {
    let mut rule = options.into_rule(resolve_subject(home, who)?)?;
    let mut saved = None;
    edit_rules(home, |rules| {
        if let Some(existing) = rules.rule_for(&rule.who) {
            rule.addr = existing.addr.clone();
            rule.roaming = existing.roaming;
            rule.dial_only = existing.dial_only;
            rule.inbound_only = existing.inbound_only;
            if rule.name.is_none() {
                rule.name = existing.name.clone();
            }
        }
        saved = Some(rule.clone());
        rules.upsert(rule)
    })?;
    Ok(saved.expect("the edit ran"))
}

/// `fabric trust rm WHO`. Removing a key's rule cuts off every member it
/// admitted; their records stay until `fabric trust prune --orphans`.
pub fn remove_rule(home: &FabricHome, who: &str) -> Result<bool> {
    let subject = resolve_subject(home, who)?;
    let mut removed = false;
    edit_rules(home, |rules| {
        removed = rules.remove(&subject);
        Ok(())
    })?;
    Ok(removed)
}

/// `fabric trust key new NAME …`: make a key, hold it, accept it with the
/// given grants (unless `accept` is false), and return it. Its bootstrap list
/// names this machine, so the ticket leads new machines here.
pub fn new_key(
    home: &FabricHome,
    local: EndpointId,
    name: &str,
    options: RuleOptions,
    accept: bool,
) -> Result<HeldKey> {
    let store = KeyStore::new(home.keys_dir());
    if store.load(name).is_ok() {
        bail!("a key named {name:?} is already held here");
    }
    let mut key = HeldKey::generate(name)?;
    if accept {
        key.bootstrap.push(local);
        let options = RuleOptions {
            name: options.name.clone().or_else(|| Some(name.to_string())),
            ..options
        };
        let rule = options.into_rule(Subject::Key(key.id()))?;
        edit_rules(home, |rules| rules.upsert(rule))?;
    }
    store.save(&key)?;
    Ok(key)
}

/// `fabric trust key import TICKET` (and `fabric up --key TICKET`): hold the
/// key in the ticket. With `accept`, also accept other holders of it.
pub fn import_key(home: &FabricHome, ticket: &str, accept: Option<RuleOptions>) -> Result<HeldKey> {
    let key = HeldKey::from_ticket(ticket)?;
    let store = KeyStore::new(home.keys_dir());
    store.save(&key)?;
    if let Some(options) = accept {
        let options = RuleOptions {
            name: options.name.clone().or_else(|| Some(key.name.clone())),
            ..options
        };
        let rule = options.into_rule(Subject::Key(key.id()))?;
        edit_rules(home, |rules| rules.upsert(rule))?;
    }
    Ok(key)
}

/// `fabric trust key ticket NAME`: the ticket for a held key. If this machine
/// accepts the key, it is added to the bootstrap list first.
pub fn ticket(home: &FabricHome, local: EndpointId, name: &str) -> Result<String> {
    let store = KeyStore::new(home.keys_dir());
    let mut key = store.load(name)?;
    let book = PeerBook::load(home)?;
    if book
        .trust()
        .live_key_rule(&key.id(), OffsetDateTime::now_utc())
        .is_some()
        && !key.bootstrap.contains(&local)
    {
        key.bootstrap.insert(0, local);
        store.save(&key)?;
    }
    Ok(key.to_ticket())
}

#[derive(Debug, Serialize)]
pub struct KeyView {
    pub name: String,
    pub id: String,
    pub accepted_here: bool,
    pub bootstrap: Vec<String>,
}

pub fn list_keys(home: &FabricHome) -> Result<Vec<KeyView>> {
    let book = PeerBook::load(home)?;
    let now = OffsetDateTime::now_utc();
    Ok(KeyStore::new(home.keys_dir())
        .load_all()?
        .into_iter()
        .map(|key| KeyView {
            accepted_here: book.trust().live_key_rule(&key.id(), now).is_some(),
            id: format!("key:{}", key.id()),
            bootstrap: key.bootstrap.iter().map(ToString::to_string).collect(),
            name: key.name,
        })
        .collect())
}

pub fn remove_key(home: &FabricHome, name: &str) -> Result<bool> {
    KeyStore::new(home.keys_dir()).remove(name)
}

/// `fabric trust prune [--orphans]`: forget idle members, and with
/// `orphans`, members whose key has no rule any more.
pub fn prune(home: &FabricHome, orphans: bool) -> Result<usize> {
    let book = PeerBook::load(home)?;
    let store = PeerBook::member_store(home);
    let mut members = store.load()?;
    let removed = members.prune(book.trust(), OffsetDateTime::now_utc(), orphans);
    if removed > 0 {
        store.save(&members)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use iroh::SecretKey;

    use super::*;

    fn home() -> (tempfile::TempDir, FabricHome) {
        let dir = tempfile::tempdir().unwrap();
        let home = FabricHome::new(dir.path());
        home.prepare().unwrap();
        (dir, home)
    }

    fn allow(services: &[&str]) -> RuleOptions {
        RuleOptions {
            allow: services.iter().map(|s| s.to_string()).collect(),
            ..RuleOptions::default()
        }
    }

    #[test]
    fn new_key_holds_accepts_and_writes_a_ticket_that_leads_here() {
        let (_dir, home) = home();
        let local = SecretKey::generate().public();
        let key = new_key(&home, local, "fleet", allow(&["plugin:mcp"]), true).unwrap();
        assert_eq!(key.bootstrap, vec![local]);
        let book = PeerBook::load(&home).unwrap();
        let rule = book.trust().rule_for(&Subject::Key(key.id())).unwrap();
        assert_eq!(rule.allow, vec!["plugin:mcp"]);
        assert_eq!(rule.name.as_deref(), Some("fleet"));
        let text = fs::read_to_string(home.peers_path()).unwrap();
        assert!(text.contains("[[trust]]"), "{text}");
        assert!(!text.contains(&data_encoding::HEXLOWER.encode(&key.secret.to_bytes())));
        let views = list_keys(&home).unwrap();
        assert_eq!(views.len(), 1);
        assert!(views[0].accepted_here);
        assert!(new_key(&home, local, "fleet", allow(&[]), true).is_err());
    }

    #[test]
    fn importing_a_ticket_on_another_machine_holds_and_optionally_accepts() {
        let (_a, first) = home();
        let (_b, second) = home();
        let local = SecretKey::generate().public();
        let key = new_key(&first, local, "fleet", allow(&["plugin:mcp"]), true).unwrap();
        let ticket = ticket(&first, local, "fleet").unwrap();

        let imported = import_key(&second, &ticket, None).unwrap();
        assert_eq!(imported.id(), key.id());
        assert_eq!(imported.bootstrap, vec![local]);
        assert!(PeerBook::load(&second).unwrap().trust().is_empty());

        import_key(
            &second,
            &ticket,
            Some(allow(&["plugin:mcp", "plugin:smalltalk"])),
        )
        .unwrap();
        let rule = PeerBook::load(&second)
            .unwrap()
            .trust()
            .rule_for(&Subject::Key(key.id()))
            .cloned()
            .unwrap();
        assert_eq!(rule.allow, vec!["plugin:mcp", "plugin:smalltalk"]);
    }

    #[test]
    fn rules_can_name_a_held_key_by_name_and_be_removed() {
        let (_dir, home) = home();
        let local = SecretKey::generate().public();
        let key = new_key(&home, local, "cloud", allow(&[]), false).unwrap();
        assert!(PeerBook::load(&home).unwrap().trust().is_empty());
        let rule = add_rule(
            &home,
            "cloud",
            RuleOptions {
                allow: vec!["plugin:smalltalk".into()],
                ephemeral_after: Some("24h".into()),
                expires: Some("30d".into()),
                max_members: Some(5),
                ..RuleOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rule.who, Subject::Key(key.id()));
        assert!(rule.expires.unwrap() > OffsetDateTime::now_utc());
        assert!(remove_rule(&home, "cloud").unwrap());
        assert!(!remove_rule(&home, "cloud").unwrap());
        assert!(add_rule(&home, "nope", allow(&["x"])).is_err());
    }

    #[test]
    fn node_rules_and_denies_from_the_command_line() {
        let (_dir, home) = home();
        let node = SecretKey::generate().public();
        add_rule(
            &home,
            &format!("node:{node}"),
            RuleOptions {
                deny: vec!["*".into()],
                ..RuleOptions::default()
            },
        )
        .unwrap();
        assert!(!PeerBook::load(&home).unwrap().accepts_inbound(&node));
        let error = add_rule(
            &home,
            &format!("node:{node}"),
            RuleOptions {
                max_members: Some(2),
                ..RuleOptions::default()
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("only applies to key: rules"));
    }

    #[test]
    fn ticket_adds_this_machine_once_it_accepts_the_key() {
        let (_dir, home) = home();
        let local = SecretKey::generate().public();
        new_key(&home, local, "cloud", allow(&[]), false).unwrap();
        let before = HeldKey::from_ticket(&ticket(&home, local, "cloud").unwrap()).unwrap();
        assert!(before.bootstrap.is_empty());
        add_rule(&home, "cloud", allow(&["plugin:smalltalk"])).unwrap();
        let after = HeldKey::from_ticket(&ticket(&home, local, "cloud").unwrap()).unwrap();
        assert_eq!(after.bootstrap, vec![local]);
    }

    #[test]
    fn instants_accept_rfc3339_or_a_duration_from_now() {
        assert!(parse_instant("2026-12-31T00:00:00Z").is_ok());
        assert!(parse_instant("7d").unwrap() > OffsetDateTime::now_utc());
        assert!(parse_instant("tomorrow").is_err());
    }
}
