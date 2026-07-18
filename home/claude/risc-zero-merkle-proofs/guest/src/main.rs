#![no_main]
risc0_zkvm::guest::entry!(main);

use risc0_zkvm::guest::env;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ── Input structure passed from host into the guest ───────────────────────────

#[derive(Serialize, Deserialize)]
pub struct MerkleInput {
    /// The leaf value we are proving membership for
    pub leaf: [u8; 32],
    /// Sibling hashes along the path from leaf to root
    pub proof_path: Vec<[u8; 32]>,
    /// For each level: false = sibling is on right, true = sibling is on left
    pub path_indices: Vec<bool>,
    /// Which hash function to use
    pub use_poseidon: bool,
    /// Expected root (the public output we commit to)
    pub expected_root: [u8; 32],
}

// ── Output committed to the journal (public) ──────────────────────────────────

#[derive(Serialize, Deserialize)]
pub struct MerkleOutput {
    pub root: [u8; 32],
    pub leaf: [u8; 32],
    pub depth: u32,
    pub verified: bool,
    pub hash_fn: String,
}

fn main() {
    // Read input from host
    let input: MerkleInput = env::read();

    let depth = input.proof_path.len() as u32;
    let hash_fn = if input.use_poseidon {
        "poseidon".to_string()
    } else {
        "sha256".to_string()
    };

    // Compute the root by walking up the Merkle path
    let computed_root = if input.use_poseidon {
        compute_root_poseidon(&input.leaf, &input.proof_path, &input.path_indices)
    } else {
        compute_root_sha256(&input.leaf, &input.proof_path, &input.path_indices)
    };

    let verified = computed_root == input.expected_root;

    // Commit public output to journal
    let output = MerkleOutput {
        root: computed_root,
        leaf: input.leaf,
        depth,
        verified,
        hash_fn,
    };

    env::commit(&output);
}

// ── SHA-256 Merkle path computation ──────────────────────────────────────────

fn compute_root_sha256(
    leaf: &[u8; 32],
    proof_path: &[[u8; 32]],
    path_indices: &[bool],
) -> [u8; 32] {
    let mut current = *leaf;

    for (sibling, is_left) in proof_path.iter().zip(path_indices.iter()) {
        current = if *is_left {
            // sibling is on the left
            sha256_pair(sibling, &current)
        } else {
            // sibling is on the right
            sha256_pair(&current, sibling)
        };
    }

    current
}

fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

// ── Poseidon Merkle path computation ─────────────────────────────────────────
// Poseidon is optimised for ZK circuits — far fewer constraints than SHA-256.
// We use a simplified field-element representation over [u8; 32].

fn compute_root_poseidon(
    leaf: &[u8; 32],
    proof_path: &[[u8; 32]],
    path_indices: &[bool],
) -> [u8; 32] {
    let mut current = *leaf;

    for (sibling, is_left) in proof_path.iter().zip(path_indices.iter()) {
        current = if *is_left {
            poseidon_pair(sibling, &current)
        } else {
            poseidon_pair(&current, sibling)
        };
    }

    current
}

fn poseidon_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    // Poseidon over BN254 field elements
    // We treat each [u8;32] as a field element (little-endian)
    use poseidon_rs::Poseidon;

    let poseidon = Poseidon::new();

    // Convert bytes to field element strings for poseidon-rs
    let l = bytes_to_fr(left);
    let r = bytes_to_fr(right);

    let result = poseidon.hash(vec![l, r]).expect("poseidon hash failed");

    // Convert back to bytes
    fr_to_bytes(&result)
}

fn bytes_to_fr(bytes: &[u8; 32]) -> poseidon_rs::Fr {
    use std::str::FromStr;
    // Interpret bytes as big-endian u256, convert to decimal string for Fr
    let mut n = num_bigint::BigUint::from_bytes_be(bytes);
    // Reduce mod BN254 field prime to stay in field
    let p = num_bigint::BigUint::from_str(
        "21888242871839275222246405745257275088548364400416034343698204186575808495617"
    ).unwrap();
    n %= &p;
    poseidon_rs::Fr::from_str(&n.to_str_radix(10)).expect("Fr conversion failed")
}

fn fr_to_bytes(fr: &poseidon_rs::Fr) -> [u8; 32] {
    use poseidon_rs::Field;
    let s = format!("{:?}", fr);
    // Fr debug output is hex — parse it back to bytes
    let hex_str = s.trim_start_matches("Fr(").trim_end_matches(')');
    let hex_clean = hex_str.trim_start_matches("0x");
    let bytes = hex::decode(format!("{:0>64}", hex_clean)).unwrap_or([0u8; 32]);
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}
