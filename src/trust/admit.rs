//! The admission handshake: how a node proves it holds an admission key and is
//! recorded as a member. Runs on its own ALPN, the one protocol a node with no
//! trust may connect with. See docs/trust.md.
//!
//! Both sides prove keys to each other in one exchange, so a fleet member that
//! joins is also accepted by the members it joins through:
//!
//! ```text
//! client → server  Hello     { nonce, offers, accepts }
//! server → client  Challenge { nonce, wants, proofs }
//! client → server  Proofs    { proofs }
//! server → client  Outcome   { admitted_by, refusal, members }
//! ```
//!
//! The protocol is written against any byte stream, so it is tested without a
//! network; the daemon runs it over one bidirectional iroh stream.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::{EndpointId, PublicKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use super::{
    keys::HeldKey,
    members::Refusal,
    proof::{Exchange, Nonce, Proof, new_nonce},
};

pub const ADMIT_ALPN: &[u8] = b"fabric/admit/1";

/// No message in this protocol comes close to this. A peer that sends more is
/// refused before it is parsed.
const MAX_MESSAGE: usize = 64 * 1024;
/// More keys than this in one message is not a real fleet.
const MAX_KEYS: usize = 32;
/// The whole exchange must finish within this.
pub const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    v: u8,
    #[serde(with = "nonce_hex")]
    nonce: Nonce,
    /// Keys the client holds and can prove.
    offers: Vec<PublicKey>,
    /// Keys the client accepts, so the server can prove the ones it holds.
    accepts: Vec<PublicKey>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    #[serde(with = "nonce_hex")]
    nonce: Nonce,
    /// Of the keys the client offered, the ones this server accepts.
    wants: Vec<PublicKey>,
    /// The server's proofs for keys it holds that the client accepts.
    proofs: Vec<Proof>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proofs {
    proofs: Vec<Proof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    /// The key the server admitted the client by, if any.
    pub admitted_by: Option<PublicKey>,
    /// Why not, in words, if the client offered a key the server wanted but
    /// was not admitted.
    pub refusal: Option<String>,
    /// Other live members of `admitted_by`, for the client to join next.
    pub members: Vec<EndpointId>,
}

/// What the client learned from one handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    /// What the server decided about us.
    pub outcome: Outcome,
    /// The key we admitted the server by, if it proved one we accept.
    pub admitted_server_by: Option<PublicKey>,
}

/// One side's view of trust, as the handshake needs it.
pub trait Admitter {
    /// Admission keys this machine accepts now.
    fn accepted(&self) -> Vec<PublicKey>;
    /// Admission keys this machine holds.
    fn held(&self) -> Vec<HeldKey>;
    /// Record `node` as a member admitted by `key`, persist it, and return the
    /// other live members of `key`.
    fn admit(
        &self,
        node: EndpointId,
        key: PublicKey,
    ) -> impl std::future::Future<Output = Result<Vec<EndpointId>, Refusal>> + Send;
}

/// Answer one admission handshake from `client` on `stream`.
pub async fn serve<S, A>(
    stream: S,
    local: EndpointId,
    client: EndpointId,
    admitter: &A,
) -> Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Admitter,
{
    tokio::time::timeout(DEADLINE, serve_inner(stream, local, client, admitter))
        .await
        .context("admission handshake timed out")?
}

async fn serve_inner<S, A>(
    stream: S,
    local: EndpointId,
    client: EndpointId,
    admitter: &A,
) -> Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Admitter,
{
    let mut stream = BufReader::new(stream);
    let hello: Hello = read_message(&mut stream).await?;
    if hello.v != 1 {
        bail!("admission protocol version {} is not supported", hello.v);
    }
    check_count("offers", hello.offers.len())?;
    check_count("accepts", hello.accepts.len())?;

    let accepted = admitter.accepted();
    let wants: Vec<PublicKey> = hello
        .offers
        .iter()
        .filter(|key| accepted.contains(key))
        .copied()
        .collect();
    let server_nonce = new_nonce();
    let proofs = admitter
        .held()
        .iter()
        .filter(|key| hello.accepts.contains(&key.id()))
        .map(|key| {
            Exchange {
                prover: &local,
                verifier: &client,
                prover_nonce: &server_nonce,
                verifier_nonce: &hello.nonce,
            }
            .prove(&key.secret)
        })
        .collect();
    write_message(
        &mut stream,
        &Challenge {
            nonce: server_nonce,
            wants: wants.clone(),
            proofs,
        },
    )
    .await?;

    let answer: Proofs = read_message(&mut stream).await?;
    check_count("proofs", answer.proofs.len())?;
    let exchange = Exchange {
        prover: &client,
        verifier: &local,
        prover_nonce: &hello.nonce,
        verifier_nonce: &server_nonce,
    };
    // The first wanted key with a valid proof, in the order the server listed
    // them. A forged or unwanted proof is ignored, never trusted.
    let proved = wants.iter().find(|key| {
        answer
            .proofs
            .iter()
            .any(|proof| proof.key == **key && exchange.verify(proof))
    });
    let outcome = match proved {
        None => Outcome {
            admitted_by: None,
            refusal: (!wants.is_empty())
                .then(|| "no valid proof for a key this machine accepts".to_string()),
            members: Vec::new(),
        },
        Some(key) => match admitter.admit(client, *key).await {
            Ok(members) => Outcome {
                admitted_by: Some(*key),
                refusal: None,
                members: members
                    .into_iter()
                    .filter(|node| *node != client && *node != local)
                    .take(MAX_KEYS * 8)
                    .collect(),
            },
            Err(refusal) => Outcome {
                admitted_by: None,
                refusal: Some(refusal.to_string()),
                members: Vec::new(),
            },
        },
    };
    write_message(&mut stream, &outcome).await?;
    stream.get_mut().shutdown().await.ok();
    Ok(outcome)
}

/// Run one admission handshake as the client, against `server`.
pub async fn join<S, A>(
    stream: S,
    local: EndpointId,
    server: EndpointId,
    admitter: &A,
) -> Result<Joined>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Admitter,
{
    tokio::time::timeout(DEADLINE, join_inner(stream, local, server, admitter))
        .await
        .context("admission handshake timed out")?
}

async fn join_inner<S, A>(
    stream: S,
    local: EndpointId,
    server: EndpointId,
    admitter: &A,
) -> Result<Joined>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Admitter,
{
    let mut stream = BufReader::new(stream);
    let held = admitter.held();
    let accepted = admitter.accepted();
    let client_nonce = new_nonce();
    write_message(
        &mut stream,
        &Hello {
            v: 1,
            nonce: client_nonce,
            offers: held.iter().map(HeldKey::id).take(MAX_KEYS).collect(),
            accepts: accepted.iter().copied().take(MAX_KEYS).collect(),
        },
    )
    .await?;

    let challenge: Challenge = read_message(&mut stream).await?;
    check_count("wants", challenge.wants.len())?;
    check_count("proofs", challenge.proofs.len())?;

    // Did the server prove a key we accept? Then it is our member too.
    let server_exchange = Exchange {
        prover: &server,
        verifier: &local,
        prover_nonce: &challenge.nonce,
        verifier_nonce: &client_nonce,
    };
    let server_key = accepted.iter().find(|key| {
        challenge
            .proofs
            .iter()
            .any(|proof| proof.key == **key && server_exchange.verify(proof))
    });

    let proofs = held
        .iter()
        .filter(|key| challenge.wants.contains(&key.id()))
        .map(|key| {
            Exchange {
                prover: &local,
                verifier: &server,
                prover_nonce: &client_nonce,
                verifier_nonce: &challenge.nonce,
            }
            .prove(&key.secret)
        })
        .collect();
    write_message(&mut stream, &Proofs { proofs }).await?;
    let outcome: Outcome = read_message(&mut stream).await?;

    let admitted_server_by = match server_key {
        Some(key) => match admitter.admit(server, *key).await {
            Ok(_) => Some(*key),
            Err(refusal) => {
                tracing::info!(peer = %server, %refusal, "did not admit a node that proved one of our keys");
                None
            }
        },
        None => None,
    };
    Ok(Joined {
        outcome,
        admitted_server_by,
    })
}

fn check_count(field: &str, count: usize) -> Result<()> {
    if count > MAX_KEYS {
        bail!("admission message lists {count} {field}; at most {MAX_KEYS} are allowed");
    }
    Ok(())
}

async fn write_message<S: AsyncRead + AsyncWrite + Unpin, T: Serialize>(
    stream: &mut BufReader<S>,
    message: &T,
) -> Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_message<R: AsyncRead + Unpin, T: DeserializeOwned>(
    stream: &mut BufReader<R>,
) -> Result<T> {
    let mut line = Vec::new();
    let mut limited = (&mut *stream).take(MAX_MESSAGE as u64 + 1);
    let read = limited.read_until(b'\n', &mut line).await?;
    if read == 0 {
        bail!("the other side closed the admission handshake early");
    }
    if line.len() > MAX_MESSAGE || !line.ends_with(b"\n") {
        bail!("admission message is too large or incomplete");
    }
    serde_json::from_slice(&line).context("admission message is not valid")
}

mod nonce_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(nonce: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&data_encoding::HEXLOWER.encode(nonce))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let raw = String::deserialize(deserializer)?;
        let bytes = data_encoding::HEXLOWER
            .decode(raw.as_bytes())
            .map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("a nonce is 32 bytes"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use iroh::SecretKey;
    use time::OffsetDateTime;

    use super::*;
    use crate::trust::{Members, Subject, TrustRule, TrustRules};

    /// An in-memory machine: its rules, held keys and members.
    pub(crate) struct Machine {
        pub id: EndpointId,
        pub rules: TrustRules,
        pub keys: Vec<HeldKey>,
        pub members: Mutex<Members>,
    }

    impl Machine {
        pub fn new() -> Self {
            Self {
                id: SecretKey::generate().public(),
                rules: TrustRules::default(),
                keys: Vec::new(),
                members: Mutex::new(Members::default()),
            }
        }

        pub fn accepting(mut self, key: &HeldKey, allow: &[&str]) -> Self {
            let mut rule = TrustRule::new(Subject::Key(key.id()));
            rule.allow = allow.iter().map(|s| s.to_string()).collect();
            self.rules.upsert(rule).unwrap();
            self
        }

        pub fn holding(mut self, key: &HeldKey) -> Self {
            self.keys.push(key.clone());
            self
        }

        pub fn key_of(&self, node: &EndpointId) -> Option<PublicKey> {
            self.members.lock().unwrap().key_of(node).copied()
        }
    }

    impl Admitter for Machine {
        fn accepted(&self) -> Vec<PublicKey> {
            self.rules.accepted_keys(OffsetDateTime::now_utc())
        }

        fn held(&self) -> Vec<HeldKey> {
            self.keys.clone()
        }

        async fn admit(
            &self,
            node: EndpointId,
            key: PublicKey,
        ) -> Result<Vec<EndpointId>, Refusal> {
            let now = OffsetDateTime::now_utc();
            let mut members = self.members.lock().unwrap();
            members.admit(node, key, &self.rules, now)?;
            Ok(members
                .live_members_of(&key, &self.rules, now)
                .map(|member| member.node)
                .collect())
        }
    }

    async fn handshake(client: &Machine, server: &Machine) -> (Result<Joined>, Result<Outcome>) {
        let (a, b) = tokio::io::duplex(MAX_MESSAGE * 2);
        tokio::join!(
            join(a, client.id, server.id, client),
            serve(b, server.id, client.id, server)
        )
    }

    #[tokio::test]
    async fn a_holder_is_admitted_and_both_sides_record_each_other() {
        let fleet = HeldKey::generate("fleet").unwrap();
        let server = Machine::new()
            .accepting(&fleet, &["plugin:mcp"])
            .holding(&fleet);
        let client = Machine::new()
            .accepting(&fleet, &["plugin:mcp"])
            .holding(&fleet);
        let (joined, served) = handshake(&client, &server).await;
        let joined = joined.unwrap();
        assert_eq!(joined.outcome.admitted_by, Some(fleet.id()));
        assert_eq!(joined.admitted_server_by, Some(fleet.id()));
        assert_eq!(served.unwrap(), joined.outcome);
        assert_eq!(server.key_of(&client.id), Some(fleet.id()));
        assert_eq!(client.key_of(&server.id), Some(fleet.id()));
    }

    #[tokio::test]
    async fn holding_a_key_without_accepting_it_is_one_way() {
        let cloud = HeldKey::generate("cloud").unwrap();
        let server = Machine::new().accepting(&cloud, &["plugin:smalltalk"]);
        let client = Machine::new().holding(&cloud);
        let joined = handshake(&client, &server).await.0.unwrap();
        assert_eq!(joined.outcome.admitted_by, Some(cloud.id()));
        assert_eq!(joined.admitted_server_by, None);
        assert_eq!(client.key_of(&server.id), None);
    }

    #[tokio::test]
    async fn a_key_the_server_does_not_accept_admits_nothing_quietly() {
        let (fleet, other) = (
            HeldKey::generate("fleet").unwrap(),
            HeldKey::generate("other").unwrap(),
        );
        let server = Machine::new().accepting(&fleet, &["plugin:mcp"]);
        let client = Machine::new().holding(&other);
        let joined = handshake(&client, &server).await.0.unwrap();
        assert_eq!(
            joined.outcome,
            Outcome {
                admitted_by: None,
                refusal: None,
                members: vec![]
            }
        );
        assert!(server.members.lock().unwrap().all().is_empty());
    }

    #[tokio::test]
    async fn a_full_key_is_refused_with_the_reason() {
        let fleet = HeldKey::generate("fleet").unwrap();
        let mut server = Machine::new().accepting(&fleet, &["plugin:mcp"]);
        let mut rule = server
            .rules
            .rule_for(&Subject::Key(fleet.id()))
            .unwrap()
            .clone();
        rule.max_members = Some(1);
        server.rules.upsert(rule).unwrap();
        let first = Machine::new().holding(&fleet);
        let second = Machine::new().holding(&fleet);
        assert!(
            handshake(&first, &server)
                .await
                .0
                .unwrap()
                .outcome
                .admitted_by
                .is_some()
        );
        let refused = handshake(&second, &server).await.0.unwrap().outcome;
        assert_eq!(refused.admitted_by, None);
        assert!(refused.refusal.unwrap().contains("1 members"));
    }

    #[tokio::test]
    async fn the_outcome_lists_other_members_to_join_next() {
        let fleet = HeldKey::generate("fleet").unwrap();
        let hub = Machine::new()
            .accepting(&fleet, &["plugin:mcp"])
            .holding(&fleet);
        let a = Machine::new()
            .accepting(&fleet, &["plugin:mcp"])
            .holding(&fleet);
        let b = Machine::new()
            .accepting(&fleet, &["plugin:mcp"])
            .holding(&fleet);
        assert!(
            handshake(&a, &hub)
                .await
                .0
                .unwrap()
                .outcome
                .members
                .is_empty()
        );
        let joined = handshake(&b, &hub).await.0.unwrap();
        assert_eq!(joined.outcome.members, vec![a.id]);
        // b then joins a directly, using the list.
        let direct = handshake(&b, &a).await.0.unwrap();
        assert_eq!(direct.outcome.admitted_by, Some(fleet.id()));
        assert_eq!(a.key_of(&b.id), Some(fleet.id()));
    }

    /// A client that sends a proof made for a different server must not get in.
    #[tokio::test]
    async fn a_proof_made_for_another_server_is_rejected() {
        let fleet = HeldKey::generate("fleet").unwrap();
        let server = Machine::new().accepting(&fleet, &["plugin:mcp"]);
        let elsewhere = SecretKey::generate().public();
        let thief = SecretKey::generate().public();
        let (mut client_side, server_side) = tokio::io::duplex(MAX_MESSAGE * 2);
        let served = tokio::spawn({
            let server_id = server.id;
            async move {
                serve(server_side, server_id, thief, &server)
                    .await
                    .map(|o| (o, server))
            }
        });
        let client_nonce = new_nonce();
        let mut line = serde_json::to_vec(&Hello {
            v: 1,
            nonce: client_nonce,
            offers: vec![fleet.id()],
            accepts: vec![],
        })
        .unwrap();
        line.push(b'\n');
        client_side.write_all(&line).await.unwrap();
        let mut reader = BufReader::new(client_side);
        let challenge: Challenge = read_message(&mut reader).await.unwrap();
        // Signed for a different verifier: a replay from another exchange.
        let stolen = Exchange {
            prover: &thief,
            verifier: &elsewhere,
            prover_nonce: &client_nonce,
            verifier_nonce: &challenge.nonce,
        }
        .prove(&fleet.secret);
        let mut line = serde_json::to_vec(&Proofs {
            proofs: vec![stolen],
        })
        .unwrap();
        line.push(b'\n');
        reader.get_mut().write_all(&line).await.unwrap();
        let outcome: Outcome = read_message(&mut reader).await.unwrap();
        assert_eq!(outcome.admitted_by, None);
        let (_, server) = served.await.unwrap().unwrap();
        assert!(server.members.lock().unwrap().all().is_empty());
    }

    #[tokio::test]
    async fn oversized_and_garbage_messages_are_refused() {
        let server = Machine::new();
        for payload in [
            vec![b'x'; MAX_MESSAGE + 10],
            b"not json\n".to_vec(),
            b"{\"v\":2,\"nonce\":\"00\",\"offers\":[],\"accepts\":[]}\n".to_vec(),
        ] {
            let (mut client_side, server_side) = tokio::io::duplex(MAX_MESSAGE * 4);
            client_side.write_all(&payload).await.unwrap();
            client_side.shutdown().await.unwrap();
            let client = SecretKey::generate().public();
            assert!(
                serve(server_side, server.id, client, &server)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_times_out() {
        let server = Machine::new();
        let (_client_side, server_side) = tokio::io::duplex(1024);
        let client = SecretKey::generate().public();
        let error = serve(server_side, server.id, client, &server)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"));
    }
}
