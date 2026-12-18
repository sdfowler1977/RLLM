#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "$(dirname "$0")/.." && pwd)
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
output=${1:-"$project_dir/output/console-pinned"}
mkdir -p "$(dirname "$output")"
printf 'console compiler: %s
' "$("$CLIENT_RUST/bin/rustc" --version)"
rea_rlib="$(dirname "$output")/librea_native.rlib"
if [[ -n "${REA_CORE:-}" && -f "$REA_CORE" ]]; then
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$REA_CORE" -o "$rea_rlib"
else
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$project_dir/core/rea_cabi_stub.rs" -o "$rea_rlib"
fi
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name client \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  -C linker-features=-lld --extern rea_native="$rea_rlib" \
  "$project_dir/core/console.rs" -o "$output"
printf 'console binary: %s
' "$output"
