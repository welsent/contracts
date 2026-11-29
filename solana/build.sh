#!/usr/bin/env bash
# Builds the Solana programs in the official Anchor image (nothing installed on the host):
#   solana/build.sh [anchor args…]   (default: build --no-idl)
# The program keypair (its address) lives in target/deploy (git-ignored); keep a copy outside the repo.
set -euo pipefail
cd "$(dirname "$0")"
docker run --rm --platform linux/amd64 -v "$PWD":/work -w /work \
  -v welsent-solana-cargo:/root/.cargo/registry -v welsent-solana-target:/work/target-cache \
  solanafoundation/anchor:v1.0.2 bash -lc "anchor ${*:-build --no-idl}"
