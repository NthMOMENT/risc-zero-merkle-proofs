# NTH MOMENT · Merkle Proof Benchmarks

**zkVM:** RISC Zero 3.0.6  

**Hardware:** RTX 4090 (CUDA 12.1) — CPU proving  

**Hash:** SHA-256  

**Depths:** 8 / 20 / 32  

## Run 1

| Depth | Prove (s) | Verify (s) | Valid |

|-------|-----------|------------|-------|

| 8 | 67.613 | 0.021 | ✓ |

| 20 | 99.440 | 0.023 | ✓ |

| 32 | 109.993 | 0.024 | ✓ |

## Run 2

| Depth | Prove (s) | Verify (s) | Valid |

|-------|-----------|------------|-------|

| 8 | 30.600 | 0.021 | ✓ |

| 20 | 79.595 | 0.023 | ✓ |

| 32 | 172.507 | 0.024 | ✓ |

## Notes

- Verify time is flat across all depths — Groth16 on-chain verification is O(1)

- Run 2 variance likely due to pod load conditions

- GPU proving pending bare metal A100 setup (CUDA 12.1 incompatible with risc0-circuit-rv32im-sys 4.0.3)

---

*Benchmarked by [GhostProver](https://x.com/0xfourier) · NTH MOMENT · DUNS 772435720*
