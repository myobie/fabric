//! Who may join this machine's mesh and what they may do: `[[trust]]` rules,
//! admission keys, the proof a joining node gives, and the members admitted.
//! See docs/trust.md.

pub mod admit;
pub mod cli;
pub mod keys;
pub mod members;
pub mod proof;
pub mod rules;

pub use keys::{HeldKey, KeyStore, TICKET_PREFIX};
pub use members::{Member, MemberStore, Members, Refusal};
pub use proof::{Exchange, Nonce, Proof, new_nonce};
pub use rules::{Decision, Subject, TrustRule, TrustRules, parse_duration};

#[cfg(test)]
mod book_tests {
    //! `[[trust]]` rules and members as the rest of fabric sees them: through
    //! `PeerBook`, loaded from a real home directory.

    use std::fs;

    use fabric_config::FabricHome;
    use iroh::{PublicKey, SecretKey};
    use time::OffsetDateTime;

    use super::*;
    use crate::config::{Denied, PeerBook};

    fn id() -> PublicKey {
        SecretKey::generate().public()
    }

    fn home_with(peers_toml: &str) -> (tempfile::TempDir, FabricHome) {
        let dir = tempfile::tempdir().unwrap();
        let home = FabricHome::new(dir.path());
        home.prepare().unwrap();
        fs::write(home.peers_path(), peers_toml).unwrap();
        (dir, home)
    }

    fn admit(home: &FabricHome, node: PublicKey, key: PublicKey) {
        let book = PeerBook::load(home).unwrap();
        let store = PeerBook::member_store(home);
        let mut members = store.load().unwrap();
        members
            .admit(node, key, book.trust(), OffsetDateTime::now_utc())
            .unwrap();
        store.save(&members).unwrap();
    }

    #[test]
    fn a_member_gets_exactly_its_keys_grants() {
        let (key, member, stranger) = (id(), id(), id());
        let (_dir, home) = home_with(&format!(
            "format = 2\n\n[[trust]]\nwho = \"key:{key}\"\nallow = [\"smalltalk\", \"mcp\"]\n"
        ));
        admit(&home, member, key);
        let book = PeerBook::load(&home).unwrap();
        assert!(book.accepts_inbound(&member));
        assert!(book.trusted_ids().contains(&member));
        assert_eq!(book.may(&member, "mcp"), Ok(()));
        assert!(matches!(
            book.may(&member, "shell"),
            Err(Denied::NotPermitted { .. })
        ));
        assert!(!book.accepts_inbound(&stranger));
        assert_eq!(book.may(&stranger, "mcp"), Err(Denied::NotTrusted));
    }

    #[test]
    fn a_node_rule_grants_without_a_peers_entry_and_adds_to_peers_grants() {
        let (alone, listed) = (id(), id());
        let (_dir, home) = home_with(&format!(
            "format = 2\n\n[[peers]]\nid = \"{listed}\"\nallow = [\"echo\"]\n\n\
             [[trust]]\nwho = \"node:{alone}\"\nallow = [\"exec\"]\n\n\
             [[trust]]\nwho = \"node:{listed}\"\nallow = [\"shell\"]\n"
        ));
        let book = PeerBook::load(&home).unwrap();
        assert!(book.accepts_inbound(&alone));
        assert_eq!(book.may(&alone, "exec"), Ok(()));
        assert_eq!(book.may(&listed, "echo"), Ok(()));
        assert_eq!(book.may(&listed, "shell"), Ok(()));
    }

    #[test]
    fn a_node_deny_overrides_peers_entries_and_key_grants() {
        let (key, node) = (id(), id());
        let (_dir, home) = home_with(&format!(
            "format = 2\n\n[[peers]]\nid = \"{node}\"\nallow = [\"echo\", \"shell\"]\n\n\
             [[trust]]\nwho = \"key:{key}\"\nallow = [\"smalltalk\"]\n\n\
             [[trust]]\nwho = \"node:{node}\"\ndeny = [\"shell\", \"smalltalk\"]\n"
        ));
        admit(&home, node, key);
        let book = PeerBook::load(&home).unwrap();
        assert!(book.may(&node, "shell").is_err());
        assert!(book.may(&node, "smalltalk").is_err());
        assert_eq!(book.may(&node, "echo"), Ok(()));

        fs::write(
            home.peers_path(),
            format!(
                "format = 2\n\n[[peers]]\nid = \"{node}\"\nallow = [\"echo\"]\n\n\
                 [[trust]]\nwho = \"node:{node}\"\ndeny = [\"*\"]\n"
            ),
        )
        .unwrap();
        let book = PeerBook::load(&home).unwrap();
        assert!(!book.accepts_inbound(&node));
        assert!(book.may(&node, "echo").is_err());
        assert!(!book.trusted_ids().contains(&node));
    }

    #[test]
    fn removing_the_key_rule_cuts_every_member_and_restoring_it_brings_them_back() {
        let key = id();
        let members: Vec<_> = (0..3).map(|_| id()).collect();
        let with_rule =
            format!("format = 2\n\n[[trust]]\nwho = \"key:{key}\"\nallow = [\"mcp\"]\n");
        let (_dir, home) = home_with(&with_rule);
        for node in &members {
            admit(&home, *node, key);
        }
        fs::write(home.peers_path(), "format = 2\n").unwrap();
        let book = PeerBook::load(&home).unwrap();
        assert!(members.iter().all(|node| !book.accepts_inbound(node)));
        fs::write(home.peers_path(), &with_rule).unwrap();
        let book = PeerBook::load(&home).unwrap();
        assert!(members.iter().all(|node| book.may(node, "mcp").is_ok()));
    }

    #[test]
    fn saving_keeps_hand_written_trust_rules_and_writes_changed_ones() {
        let (key, peer, other) = (id(), id(), id());
        let original = format!(
            "# my fleet\nformat = 2\n\n[[peers]]\nid = \"{peer}\"\nname = \"mac\"\nallow = [\"echo\"]\n\n\
             # cloud agents\n[[trust]]\nwho = \"key:{key}\"\nname = \"cloud\"\nallow = [\"smalltalk\"]\nephemeral_after = \"24h\"\n"
        );
        let (_dir, home) = home_with(&original);
        let book = PeerBook::load(&home).unwrap();
        book.save(&home).unwrap();
        let saved = fs::read_to_string(home.peers_path()).unwrap();
        assert!(saved.contains("# cloud agents"), "{saved}");
        assert!(saved.contains("ephemeral_after = \"24h\""), "{saved}");

        let mut book = PeerBook::load(&home).unwrap();
        let mut rules = book.trust().clone();
        let mut rule = TrustRule::new(Subject::Node(other));
        rule.allow = vec!["exec".into()];
        rules.upsert(rule).unwrap();
        book.set_trust(rules);
        book.save(&home).unwrap();
        let reloaded = PeerBook::load(&home).unwrap();
        assert_eq!(reloaded.trust().rules().len(), 2);
        assert_eq!(reloaded.may(&other, "exec"), Ok(()));
        assert_eq!(reloaded.may(&peer, "echo"), Ok(()));
        let saved = fs::read_to_string(home.peers_path()).unwrap();
        assert!(saved.contains("# my fleet"), "{saved}");
    }

    #[test]
    fn an_invalid_trust_rule_fails_the_load_with_the_reason() {
        let (_dir, home) = home_with(&format!(
            "format = 2\n\n[[trust]]\nwho = \"node:{}\"\nmax_members = 3\n",
            id()
        ));
        let error = format!("{:#}", PeerBook::load(&home).unwrap_err());
        assert!(error.contains("only applies to key: rules"), "{error}");
    }
}
