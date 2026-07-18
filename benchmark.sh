#!/bin/bash
# ══════════════════════════════════════════════════════════════════
#  NTH MOMENT · risc-zero-merkle-proofs
#  One-shot setup + benchmark for RunPod (fresh pod, CUDA 12.x)
#  Usage: bash benchmark.sh
# ══════════════════════════════════════════════════════════════════

set -e
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║   NTH MOMENT · Merkle Benchmark Setup                   ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# ── Step 1: System dependencies ───────────────────────────────────
echo "▶ [1/6] Installing system dependencies..."
apt-get update -qq
apt-get install -y -qq \
    curl build-essential pkg-config libssl-dev \
    git cmake clang lld

# ── Step 2: Rust ──────────────────────────────────────────────────
echo "▶ [2/6] Installing Rust..."
if ! command -v cargo &> /dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
        sh -s -- -y --default-toolchain stable
    source "$HOME/.cargo/env"
else
    echo "   Rust already installed: $(rustc --version)"
fi
source "$HOME/.cargo/env"

# ── Step 3: RISC Zero toolchain ───────────────────────────────────
echo "▶ [3/6] Installing RISC Zero (rzup)..."
if ! command -v rzup &> /dev/null; then
    curl -L https://risczero.com/install | bash
    source "$HOME/.bashrc" 2>/dev/null || true
    export PATH="$HOME/.risc0/bin:$PATH"
fi

rzup install
echo "   RISC Zero installed: $(cargo risczero --version 2>/dev/null || echo 'ok')"

# ── Step 4: CUDA check ────────────────────────────────────────────
echo "▶ [4/6] Checking CUDA..."
nvidia-smi --query-gpu=name,memory.total,driver_version \
    --format=csv,noheader 2>/dev/null || echo "   WARNING: nvidia-smi not found"
nvcc --version 2>/dev/null || echo "   WARNING: nvcc not found — CPU proving only"

# Detect CUDA and set feature flag
if command -v nvcc &> /dev/null; then
    export CUDA_AVAILABLE=true
    CUDA_FEATURE="--features cuda"
    echo "   ✓ CUDA available — GPU proving enabled"
else
    export CUDA_AVAILABLE=false
    CUDA_FEATURE=""
    echo "   ✗ CUDA not available — falling back to CPU"
fi

# ── Step 5: Clone repo ────────────────────────────────────────────
echo "▶ [5/6] Setting up project..."
if [ ! -d "risc-zero-merkle-proofs" ]; then
    git clone https://github.com/NthMOMENT/risc-zero-merkle-proofs.git
fi
cd risc-zero-merkle-proofs

# ── Step 6: Build + Run ───────────────────────────────────────────
echo "▶ [6/6] Building and running benchmarks..."
echo "   This will take 10-20 minutes on first build (Rust compilation)."
echo ""

# CPU benchmark first
echo "══ CPU Benchmark ══════════════════════════════════════════"
RISC0_DEV_MODE=0 cargo run --release -p merkle-host 2>&1

# GPU benchmark (if CUDA available)
if [ "$CUDA_AVAILABLE" = true ]; then
    echo ""
    echo "══ GPU Benchmark (CUDA) ════════════════════════════════════"
    RISC0_DEV_MODE=0 cargo run --release -p merkle-host \
        $CUDA_FEATURE 2>&1
fi

echo ""
echo "✓ All benchmarks complete."
echo "✓ Results saved to BENCHMARK_RESULTS.md"
echo ""
cat BENCHMARK_RESULTS.md
