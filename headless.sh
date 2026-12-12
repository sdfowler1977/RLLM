#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "$(dirname "$0")" && pwd)
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
mkdir -p "$project_dir/output/headless"
# The application core reaches the REA core through rea_native::exchange. The real
# core is built from the REA tree (REA_CORE). When that is not available a stand-in
# that reports the core as not linked keeps the build honest instead of failing to
# link, and the product then reports the REA capability as unavailable.
rea_rlib="$project_dir/output/headless/librea_native.rlib"
if [[ -n "${REA_CORE:-}" && -f "$REA_CORE" ]]; then
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$REA_CORE" -o "$rea_rlib"
else
  printf 'headless: REA_CORE is not set; linking the stand-in that reports the REA core as not linked\n' >&2
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$project_dir/core/rea_native_stub.rs" -o "$rea_rlib"
fi
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name client --crate-type bin \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  -C linker-features=-lld --extern rea_native="$rea_rlib" \
  "$project_dir/core/console.rs" -o "$project_dir/output/headless/RLLM"
printf '%s\n' "$project_dir/output/headless/RLLM"
