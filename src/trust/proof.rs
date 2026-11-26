//! The signature a node gives to prove it holds an admission key.
//!
//! What is signed ties the proof to one key, one ordered pair of nodes and one
//! exchange, so a proof cannot be replayed to another machine, reflected back
//! to its sender, or reused later. See docs/trust.md.

use iroh::{EndpointId, PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};

/// Domain separation: nothing else fabric signs starts with this.
const CONTEXT: &[u8] = b"fabric-admit-v1";

pub type Nonce = [u8; 32];

pub fn new_nonce() -> Nonce {
    rand::random()
}

/// A proof that `prover` holds the secret of `key`, made for `verifier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub key: PublicKey,
    pub signature: Signature,
}

/// One exchange between two nodes: who proves, who checks, and the nonces
/// each side contributed.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    pub prover: &'a EndpointId,
    pub verifier: &'a EndpointId,
    pub prover_nonce: &'a Nonce,
    pub verifier_nonce: &'a Nonce,
}

impl Exchange<'_> {
    fn message(&self, key: &PublicKey) -> Vec<u8> {
        let mut message = Vec::with_capacity(CONTEXT.len() + 32 * 5);
        message.extend_from_slice(CONTEXT);
        message.extend_from_slice(key.as_bytes());
        message.extend_from_slice(self.prover.as_bytes());
        message.extend_from_slice(self.verifier.as_bytes());
        message.extend_from_slice(self.verifier_nonce);
        message.extend_from_slice(self.prover_nonce);
        message
    }

    pub fn prove(&self, secret: &SecretKey) -> Proof {
        let key = secret.public();
        Proof {
            key,
            signature: secret.sign(&self.message(&key)),
        }
    }

    pub fn verify(&self, proof: &Proof) -> bool {
        proof
            .key
            .verify(&self.message(&proof.key), &proof.signature)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn a_proof_verifies_only_for_its_exact_exchange() {
        let (a, b, c) = (node(), node(), node());
        let (na, nb) = (new_nonce(), new_nonce());
        let key = SecretKey::generate();
        let exchange = Exchange {
            prover: &a,
            verifier: &b,
            prover_nonce: &na,
            verifier_nonce: &nb,
        };
        let proof = exchange.prove(&key);
        assert!(exchange.verify(&proof));

        let other_nonce = new_nonce();
        let altered = [
            Exchange {
                verifier: &c,
                ..exchange
            },
            Exchange {
                prover: &c,
                ..exchange
            },
            Exchange {
                prover: &b,
                verifier: &a,
                ..exchange
            },
            Exchange {
                verifier_nonce: &other_nonce,
                ..exchange
            },
            Exchange {
                prover_nonce: &other_nonce,
                ..exchange
            },
            Exchange {
                prover_nonce: &nb,
                verifier_nonce: &na,
                ..exchange
            },
        ];
        for (index, wrong) in altered.iter().enumerate() {
            assert!(
                !wrong.verify(&proof),
                "altered exchange {index} accepted the proof"
            );
        }
    }

    #[test]
    fn a_proof_cannot_claim_a_different_key() {
        let (a, b) = (node(), node());
        let (na, nb) = (new_nonce(), new_nonce());
        let exchange = Exchange {
            prover: &a,
            verifier: &b,
            prover_nonce: &na,
            verifier_nonce: &nb,
        };
        let mut proof = exchange.prove(&SecretKey::generate());
        proof.key = SecretKey::generate().public();
        assert!(!exchange.verify(&proof));
    }

    #[test]
    fn a_proof_survives_serialization() {
        let (a, b) = (node(), node());
        let (na, nb) = (new_nonce(), new_nonce());
        let exchange = Exchange {
            prover: &a,
            verifier: &b,
            prover_nonce: &na,
            verifier_nonce: &nb,
        };
        let proof = exchange.prove(&SecretKey::generate());
        let json = serde_json::to_string(&proof).unwrap();
        let back: Proof = serde_json::from_str(&json).unwrap();
        assert!(exchange.verify(&back));
    }
}
