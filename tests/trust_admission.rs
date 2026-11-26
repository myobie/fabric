//! Admission keys end to end: real daemons on real iroh endpoints, admitting
//! each other by key and then using exactly the services the key's rule
//! allows. See docs/trust.md.

use std::{fs, time::Duration};

use anyhow::Result;
use fabric::{
    config::{FabricHome, PeerBook},
    daemon::FabricNode,
    trust::{HeldKey, KeyStore},
};
use tempfile::TempDir;

struct Machine {
    _dir: TempDir,
    home: FabricHome,
}

impl Machine {
    fn new(peers_toml: &str, keys: &[&HeldKey]) -> Result<Self> {
        let dir = TempDir::new()?;
        let home = FabricHome::new(dir.path());
        home.prepare()?;
        fs::write(home.peers_path(), format!("format = 2\n\n{peers_toml}"))?;
        let store = KeyStore::new(home.keys_dir());
        for key in keys {
            store.save(key)?;
        }
        Ok(Self { _dir: dir, home })
    }
}

fn accepting(key: &HeldKey, allow: &[&str]) -> String {
    let allow = allow
        .iter()
        .map(|service| format!("{service:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[[trust]]\nwho = \"key:{}\"\nallow = [{allow}]\n\n",
        key.id()
    )
}

async fn eventually<F, Fut>(mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..50 {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// One test, several machines, run in sequence: these start real transports,
/// and running them concurrently with each other makes timing tests flaky.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_keys_admit_members_with_exactly_their_rules_grants() -> Result<()> {
    let fleet = HeldKey::generate("fleet")?;
    let cloud = HeldKey::generate("cloud")?;
    let stranger_key = HeldKey::generate("fleet")?;

    // The hub accepts the fleet key (echo allowed) and the cloud key (nothing
    // that ping uses), and holds the fleet key itself.
    let hub = Machine::new(
        &format!(
            "{}{}",
            accepting(&fleet, &["echo"]),
            accepting(&cloud, &["smalltalk"])
        ),
        &[&fleet],
    )?;
    let laptop = Machine::new(&accepting(&fleet, &["echo"]), &[&fleet])?;
    let agent = Machine::new("", &[&cloud])?;
    let stranger = Machine::new("", &[&stranger_key])?;

    let hub_node = FabricNode::start(hub.home.clone()).await?;
    let laptop_node = FabricNode::start(laptop.home.clone()).await?;
    let agent_node = FabricNode::start(agent.home.clone()).await?;
    let stranger_node = FabricNode::start(stranger.home.clone()).await?;
    let hub_id = hub_node.id().to_string();

    // Before admission nobody gets in.
    assert!(laptop_node.ping(&hub_id).await.is_err());

    // A fleet holder is admitted, both ways, and can use echo.
    let joined = laptop_node.state().admit_to(hub_node.addr()).await?;
    assert_eq!(joined.outcome.admitted_by, Some(fleet.id()));
    assert_eq!(joined.admitted_server_by, Some(fleet.id()));
    assert_eq!(
        PeerBook::load(&hub.home)?
            .members()
            .key_of(&laptop_node.id()),
        Some(&fleet.id())
    );
    assert_eq!(
        PeerBook::load(&laptop.home)?
            .members()
            .key_of(&hub_node.id()),
        Some(&fleet.id())
    );
    assert!(
        eventually(|| async { laptop_node.ping(&hub_id).await.is_ok() }).await,
        "an admitted fleet member could not use echo"
    );
    let laptop_id = laptop_node.id().to_string();
    assert!(
        eventually(|| async { hub_node.ping(&laptop_id).await.is_ok() }).await,
        "the hub, admitted by the laptop in the same handshake, could not use echo"
    );

    // A cloud holder is admitted, one way, but its rule does not allow echo.
    let joined = agent_node.state().admit_to(hub_node.addr()).await?;
    assert_eq!(joined.outcome.admitted_by, Some(cloud.id()));
    assert_eq!(joined.admitted_server_by, None);
    assert!(agent_node.ping(&hub_id).await.is_err());

    // A key the hub does not accept admits nothing, even with the same name.
    let joined = stranger_node.state().admit_to(hub_node.addr()).await?;
    assert_eq!(joined.outcome.admitted_by, None);
    assert!(stranger_node.ping(&hub_id).await.is_err());

    // A node deny on the hub cuts the laptop off, without touching the key.
    let deny = format!(
        "format = 2\n\n{}{}[[trust]]\nwho = \"node:{}\"\ndeny = [\"*\"]\n",
        accepting(&fleet, &["echo"]),
        accepting(&cloud, &["smalltalk"]),
        laptop_node.id()
    );
    fs::write(hub.home.peers_path(), deny)?;
    hub_node.state().reload_peers().await?;
    assert!(
        eventually(|| async { laptop_node.ping(&hub_id).await.is_err() }).await,
        "a denied node could still use echo"
    );

    // Removing the key's rule removes every member admitted by it.
    fs::write(
        hub.home.peers_path(),
        format!("format = 2\n\n{}", accepting(&cloud, &["smalltalk"])),
    )?;
    hub_node.state().reload_peers().await?;
    let book = PeerBook::load(&hub.home)?;
    assert!(!book.accepts_inbound(&laptop_node.id()));
    assert!(book.accepts_inbound(&agent_node.id()));

    stranger_node.shutdown().await?;
    agent_node.shutdown().await?;
    laptop_node.shutdown().await?;
    hub_node.shutdown().await?;
    Ok(())
}

/// A machine that only holds a key is admitted one way. Once it also accepts
/// the key, a reload alone (no restart) makes its join loop handshake again,
/// and the other side is admitted too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepting_a_held_key_admits_the_other_side_without_a_restart() -> Result<()> {
    let fleet = HeldKey::generate("fleet")?;
    let hub = Machine::new(&accepting(&fleet, &["echo"]), &[&fleet])?;
    let laptop = Machine::new("", &[])?;
    let hub_node = FabricNode::start(hub.home.clone()).await?;

    // The laptop holds the key, naming the hub, and accepts nobody.
    let mut held = fleet.clone();
    held.bootstrap = vec![hub_node.id()];
    KeyStore::new(laptop.home.keys_dir()).save(&held)?;
    let laptop_node = FabricNode::start(laptop.home.clone()).await?;
    let hub_id = hub_node.id().to_string();
    let laptop_id = laptop_node.id().to_string();

    let joined = laptop_node.state().admit_to(hub_node.addr()).await?;
    assert_eq!(joined.outcome.admitted_by, Some(fleet.id()));
    assert_eq!(joined.admitted_server_by, None);
    assert!(
        eventually(|| async { laptop_node.ping(&hub_id).await.is_ok() }).await,
        "the laptop was not admitted at the hub"
    );
    assert!(hub_node.ping(&laptop_id).await.is_err());

    // Accept the key on the running laptop, as `fabric trust add` would.
    fs::write(
        laptop.home.peers_path(),
        format!("format = 2\n\n{}", accepting(&fleet, &["echo"])),
    )?;
    laptop_node.state().reload_peers().await?;
    assert!(
        eventually(|| async { hub_node.ping(&laptop_id).await.is_ok() }).await,
        "the hub was not admitted at the laptop after it accepted the key"
    );
    assert_eq!(
        PeerBook::load(&laptop.home)?
            .members()
            .key_of(&hub_node.id()),
        Some(&fleet.id())
    );

    laptop_node.shutdown().await?;
    hub_node.shutdown().await?;
    Ok(())
}
