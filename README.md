# risc-zero-merkle-proofs

Merkle membership proofs inside RISC Zero zkVM — benchmarked at depths 8, 20, and 32 with SHA-256 and Poseidon hash functions side-by-side.

Part of **NTH MOMENT** ZK Infrastructure Stack · DUNS 772435720

---

## What this proves

For a given Merkle tree of depth D, this guest program proves:
- A specific leaf exists in the tree
- The prover knows the membership path (without revealing sibling values)
- The computed root matches the committed public root

Two hash functions benchmarked:
- **SHA-256** — universally compatible, slower in ZK
- **Poseidon** — ZK-optimised over BN254, significantly fewer constraints

---

## Benchmark Results

> Results will be populated after running on RTX 4090 (CUDA 12.x)

| Depth | Hash | Prove (s) | Verify (s) | Proof Size | Valid |
|-------|------|-----------|------------|------------|-------|
| 8 | SHA-256 | — | — | — | — |
| 8 | Poseidon | — | — | — | — |
| 20 | SHA-256 | — | — | — | — |
| 20 | Poseidon | — | — | — | — |
| 32 | SHA-256 | — | — | — | — |
| 32 | Poseidon | — | — | — | — |

---

## Run it yourself

```bash
# One-shot setup + benchmark (fresh RunPod pod or bare metal)
bash benchmark.sh
```

Or manually:

```bash
# CPU
cargo run --release -p merkle-host

# GPU (CUDA)
cargo run --release -p merkle-host --features cuda
```

---

## Project structure

```
host/src/main.rs      — orchestrates proving, captures timing, writes report
guest/src/main.rs     — ZK program running inside RISC Zero (the actual proof)
methods/              — compiles guest ELF, exposes to host
benchmark.sh          — one-shot RunPod setup script
```

---

## Part of the NTH MOMENT ZK Stack

- [kaspa-pq-bench-results](https://github.com/NthMOMENT/kaspa-pq-bench-results) — Post-quantum signature benchmarks
- [theprover](https://github.com/NthMOMENT/theprover) — Python ZK benchmarking harness
- risc-zero-merkle-proofs — this repo

---

*Built by [GhostProver](https://x.com/0xfourier) · [@0xfourier](https://x.com/0xfourier)*
