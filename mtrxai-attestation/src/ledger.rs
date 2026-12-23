//! Hashes of the credit ledger. Settled transactions are grouped in batches; each batch is a
//! Merkle tree of salted leaves and points at the previous batch. Only the batch commitment is
//! ever published: it reveals nothing about peers, and deleting a salt makes its leaf
//! meaningless.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::usage_receipt::UsageReceipt;

pub type Hash = [u8; 32];

pub const LEDGER_VERSION: u8 = 1;
const BATCH_DOMAIN: &[u8] = b"mtrxai-ledger-batch";

/// One settled transaction, as hashed into a leaf. Only transactions signed by both peers enter
/// the ledger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerEntry {
    pub version: u8,
    pub req_id: String,
    pub consumer_credit_delta: i64,
    pub provider_credit_delta: i64,
    pub settled_at_micros: i64,
    pub consumer_receipt: UsageReceipt,
    pub provider_receipt: UsageReceipt,
}

/// Domain-separated from inner nodes, so a node can never pass for a leaf.
pub fn leaf_hash(salt: &Hash, entry: &LedgerEntry) -> Hash {
    // Struct fields serialize in declaration order.
    let body = serde_json::to_vec(entry).expect("ledger entry serializes");
    Sha256::new()
        .chain_update([0u8])
        .chain_update(salt)
        .chain_update(body)
        .finalize()
        .into()
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    Sha256::new()
        .chain_update([1u8])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// An odd node moves up unchanged (it is not paired with itself).
fn next_level(level: &[Hash]) -> Vec<Hash> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => node_hash(l, r),
            _ => pair[0],
        })
        .collect()
}

/// `None` for an empty batch.
pub fn merkle_root(leaves: &[Hash]) -> Option<Hash> {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = next_level(&level);
    }
    level.first().copied()
}

/// Siblings from leaf to root; `None` where the node moves up alone.
pub fn merkle_path(leaves: &[Hash], index: usize) -> Option<Vec<Option<Hash>>> {
    if index >= leaves.len() {
        return None;
    }
    let (mut level, mut index, mut path) = (leaves.to_vec(), index, Vec::new());
    while level.len() > 1 {
        path.push(level.get(index ^ 1).copied());
        level = next_level(&level);
        index /= 2;
    }
    Some(path)
}

pub fn root_from_path(leaf: Hash, mut index: usize, path: &[Option<Hash>]) -> Hash {
    let mut hash = leaf;
    for sibling in path {
        hash = match sibling {
            None => hash,
            Some(s) if index & 1 == 0 => node_hash(&hash, s),
            Some(s) => node_hash(s, &hash),
        };
        index /= 2;
    }
    hash
}

/// The published value: covers the root, its position and all earlier batches.
/// `previous` is the commitment of batch `number - 1`, zero for the first one.
pub fn batch_commitment(number: u64, previous: &Hash, root: &Hash, leaf_count: u32) -> Hash {
    Sha256::digest(batch_preimage(number, previous, root, leaf_count)).into()
}

/// The bytes whose SHA-256 is the commitment (the "file" an OpenTimestamps proof refers to).
pub fn batch_preimage(number: u64, previous: &Hash, root: &Hash, leaf_count: u32) -> Vec<u8> {
    let mut out = BATCH_DOMAIN.to_vec();
    out.push(LEDGER_VERSION);
    out.extend(number.to_be_bytes());
    out.extend(previous);
    out.extend(root);
    out.extend(leaf_count.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage_receipt::{ReceiptSignature, UsageClaim};

    fn leaves(n: u8) -> Vec<Hash> {
        (0..n).map(|i| [i; 32]).collect()
    }

    #[test]
    fn every_path_leads_to_the_root() {
        assert_eq!(merkle_root(&[]), None);
        for n in 1..=17u8 {
            let l = leaves(n);
            let root = merkle_root(&l).unwrap();
            for i in 0..l.len() {
                let path = merkle_path(&l, i).unwrap();
                assert_eq!(root_from_path(l[i], i, &path), root, "n={n} i={i}");
                assert_ne!(root_from_path([99; 32], i, &path), root);
            }
            assert!(merkle_path(&l, l.len()).is_none());
        }
    }

    #[test]
    fn commitment_covers_every_input() {
        let base = batch_commitment(1, &[0; 32], &[1; 32], 3);
        assert_ne!(base, batch_commitment(2, &[0; 32], &[1; 32], 3));
        assert_ne!(base, batch_commitment(1, &[9; 32], &[1; 32], 3));
        assert_ne!(base, batch_commitment(1, &[0; 32], &[2; 32], 3));
        assert_ne!(base, batch_commitment(1, &[0; 32], &[1; 32], 4));
    }

    #[test]
    fn salt_and_content_change_the_leaf() {
        let receipt = |role: &str| UsageReceipt {
            claim: UsageClaim {
                req_id: "r".into(),
                role: role.into(),
                consumer_peer_id: "c".into(),
                provider_peer_id: "p".into(),
                model: "m".into(),
                prompt_tokens: 10,
                completion_tokens: 25,
                total_tokens: 35,
            },
            signature: ReceiptSignature {
                version: 1,
                issued_at: 1,
                signature: String::new(),
            },
            public_key: String::new(),
        };
        let entry = LedgerEntry {
            version: LEDGER_VERSION,
            req_id: "r".into(),
            consumer_credit_delta: -35,
            provider_credit_delta: 35,
            settled_at_micros: 1,
            consumer_receipt: receipt("consumer"),
            provider_receipt: receipt("provider"),
        };
        let leaf = leaf_hash(&[1; 32], &entry);
        assert_ne!(leaf, leaf_hash(&[2; 32], &entry));
        let edited = LedgerEntry {
            provider_credit_delta: 36,
            ..entry
        };
        assert_ne!(leaf, leaf_hash(&[1; 32], &edited));
    }
}
