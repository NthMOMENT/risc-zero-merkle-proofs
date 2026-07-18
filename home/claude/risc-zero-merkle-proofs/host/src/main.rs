use anyhow::Result;
use merkle_methods::MERKLE_GUEST_ELF;
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts, VerifierContext};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;

// ── Mirror of guest's input/output types ─────────────────────────────────────

#[derive(Serialize, Deserialize)]
pub struct MerkleInput {
    pub leaf: [u8; 32],
    pub proof_path: Vec<[u8; 32]>,
    pub path_indices: Vec<bool>,
    pub use_poseidon: bool,
    pub expected_root: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug)]
pub struct MerkleOutput {
    pub root: [u8; 32],
    pub leaf: [u8; 32],
    pub depth: u32,
    pub verified: bool,
    pub hash_fn: String,
}

// ── Benchmark result for one run ──────────────────────────────────────────────

struct BenchResult {
    depth: usize,
    hash_fn: &'static str,
    prove_ms: u128,
    verify_ms: u128,
    proof_bytes: usize,
    verified: bool,
}

fn main() -> Result<()> {
    println!("\n╔══════════════════════════════════════════════════════════╗");
    println!("║   NTH MOMENT · Merkle Proof Benchmarks · RISC Zero      ║");
    println!("╚══════════════════════════════════════════════════════════╝\n");

    let depths = [8usize, 20, 32];
    let hash_fns: &[(&str, bool)] = &[("SHA-256", false), ("Poseidon", true)];

    let mut results: Vec<BenchResult> = Vec::new();

    for &depth in &depths {
        for &(hash_name, use_poseidon) in hash_fns {
            println!("▶ Running depth={depth} hash={hash_name} ...");

            // Build a synthetic Merkle tree and generate a membership proof
            let (input, _root) = build_merkle_input(depth, use_poseidon);

            // ── Prove ─────────────────────────────────────────────────────
            let t_prove = Instant::now();

            let env = ExecutorEnv::builder()
                .write(&input)?
                .build()?;

            let prover = default_prover();
            let receipt = prover.prove_with_opts(
                env,
                MERKLE_GUEST_ELF,
                &ProverOpts::groth16(),
            )?;

            let prove_ms = t_prove.elapsed().as_millis();

            // ── Verify ────────────────────────────────────────────────────
            let t_verify = Instant::now();
            receipt.verify(merkle_methods::MERKLE_GUEST_ID)?;
            let verify_ms = t_verify.elapsed().as_millis();

            // ── Decode journal ────────────────────────────────────────────
            let output: MerkleOutput = receipt.journal.decode()?;
            let proof_bytes = receipt.inner.groth16()
                .map(|g| g.seal.len())
                .unwrap_or(0);

            println!(
                "  ✓ proved={:.2}s  verified={:.3}s  size={}B  ok={}",
                prove_ms as f64 / 1000.0,
                verify_ms as f64 / 1000.0,
                proof_bytes,
                output.verified,
            );

            results.push(BenchResult {
                depth,
                hash_fn: hash_name,
                prove_ms,
                verify_ms,
                proof_bytes,
                verified: output.verified,
            });
        }
    }

    // ── Print results table ───────────────────────────────────────────────────
    print_table(&results);
    write_markdown(&results)?;

    Ok(())
}

// ── Build a synthetic Merkle tree of given depth ──────────────────────────────
// Returns (MerkleInput, root) for a random leaf at index 0.

fn build_merkle_input(depth: usize, use_poseidon: bool) -> (MerkleInput, [u8; 32]) {
    // Use a fixed leaf for reproducibility
    let leaf = sha256_bytes(b"nth-moment-merkle-benchmark-leaf");

    // Build sibling path: all siblings are hash("sibling-N")
    let mut proof_path = Vec::with_capacity(depth);
    let mut path_indices = Vec::with_capacity(depth);

    for i in 0..depth {
        let sibling = sha256_bytes(format!("sibling-{i}").as_bytes());
        proof_path.push(sibling);
        path_indices.push(false); // leaf is always on the left
    }

    // Compute the expected root by walking up the path
    let expected_root = if use_poseidon {
        compute_root_poseidon_host(&leaf, &proof_path, &path_indices)
    } else {
        compute_root_sha256_host(&leaf, &proof_path, &path_indices)
    };

    let input = MerkleInput {
        leaf,
        proof_path,
        path_indices,
        use_poseidon,
        expected_root,
    };

    (input, expected_root)
}

// ── SHA-256 root computation (host side, mirrors guest) ───────────────────────

fn compute_root_sha256_host(
    leaf: &[u8; 32],
    proof_path: &[[u8; 32]],
    path_indices: &[bool],
) -> [u8; 32] {
    let mut current = *leaf;
    for (sibling, is_left) in proof_path.iter().zip(path_indices.iter()) {
        current = if *is_left {
            sha256_pair(sibling, &current)
        } else {
            sha256_pair(&current, sibling)
        };
    }
    current
}

fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

// ── Poseidon root computation (host side) ────────────────────────────────────

fn compute_root_poseidon_host(
    leaf: &[u8; 32],
    proof_path: &[[u8; 32]],
    path_indices: &[bool],
) -> [u8; 32] {
    let mut current = *leaf;
    for (sibling, is_left) in proof_path.iter().zip(path_indices.iter()) {
        current = if *is_left {
            poseidon_pair_host(sibling, &current)
        } else {
            poseidon_pair_host(&current, sibling)
        };
    }
    current
}

fn poseidon_pair_host(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    use poseidon_rs::{Fr, Poseidon};
    use std::str::FromStr;

    let poseidon = Poseidon::new();

    let l = bytes_to_fr_host(left);
    let r = bytes_to_fr_host(right);

    let result = poseidon.hash(vec![l, r]).expect("poseidon failed");
    fr_to_bytes_host(&result)
}

fn bytes_to_fr_host(bytes: &[u8; 32]) -> poseidon_rs::Fr {
    use std::str::FromStr;
    let n = num_bigint::BigUint::from_bytes_be(bytes);
    let p = num_bigint::BigUint::from_str(
        "21888242871839275222246405745257275088548364400416034343698204186575808495617"
    ).unwrap();
    let n = n % &p;
    poseidon_rs::Fr::from_str(&n.to_str_radix(10)).unwrap()
}

fn fr_to_bytes_host(fr: &poseidon_rs::Fr) -> [u8; 32] {
    use poseidon_rs::Field;
    let s = format!("{:?}", fr);
    let hex_str = s.trim_start_matches("Fr(").trim_end_matches(')');
    let hex_clean = hex_str.trim_start_matches("0x");
    let bytes = hex::decode(format!("{:0>64}", hex_clean)).unwrap_or(vec![0u8; 32]);
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

// ── Print results table to terminal ──────────────────────────────────────────

fn print_table(results: &[BenchResult]) {
    println!("\n┌────────┬──────────┬────────────┬────────────┬────────────┬────────┐");
    println!("│ Depth  │ Hash     │ Prove (s)  │ Verify (s) │ Size (KB)  │ Valid  │");
    println!("├────────┼──────────┼────────────┼────────────┼────────────┼────────┤");

    for r in results {
        println!(
            "│ {:6} │ {:8} │ {:10.3} │ {:10.4} │ {:10.2} │ {:6} │",
            r.depth,
            r.hash_fn,
            r.prove_ms as f64 / 1000.0,
            r.verify_ms as f64 / 1000.0,
            r.proof_bytes as f64 / 1024.0,
            if r.verified { "✓" } else { "✗" },
        );
    }

    println!("└────────┴──────────┴────────────┴────────────┴────────────┴────────┘\n");
}

// ── Write markdown report ─────────────────────────────────────────────────────

fn write_markdown(results: &[BenchResult]) -> Result<()> {
    use std::io::Write;

    let mut md = String::new();
    md.push_str("# NTH MOMENT · Merkle Proof Benchmarks\n\n");
    md.push_str("**zkVM:** RISC Zero 1.2.0  \n");
    md.push_str("**GPU:** RTX 4090 (CUDA)  \n");
    md.push_str("**Hash functions:** SHA-256 vs Poseidon (BN254)  \n");
    md.push_str("**Depths:** 8 / 20 / 32  \n\n");
    md.push_str("## Results\n\n");
    md.push_str("| Depth | Hash | Prove (s) | Verify (s) | Proof Size | Valid |\n");
    md.push_str("|-------|------|-----------|------------|------------|-------|\n");

    for r in results {
        md.push_str(&format!(
            "| {} | {} | {:.3} | {:.4} | {:.2} KB | {} |\n",
            r.depth,
            r.hash_fn,
            r.prove_ms as f64 / 1000.0,
            r.verify_ms as f64 / 1000.0,
            r.proof_bytes as f64 / 1024.0,
            if r.verified { "✓" } else { "✗" },
        ));
    }

    md.push_str("\n---\n");
    md.push_str("*Benchmarked by [GhostProver](https://x.com/0xfourier) · NTH MOMENT · DUNS 772435720*\n");

    let mut file = std::fs::File::create("BENCHMARK_RESULTS.md")?;
    file.write_all(md.as_bytes())?;
    println!("📄 Report written → BENCHMARK_RESULTS.md");

    Ok(())
}
