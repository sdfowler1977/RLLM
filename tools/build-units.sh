#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "$(dirname "$0")/.." && pwd)
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
output=${1:-"$project_dir/output/console-pinned"}
mkdir -p "$(dirname "$output")"
printf 'console compiler: %s
' "$("$CLIENT_RUST/bin/rustc" --version)"
rea_rlib="$(dirname "$output")/librea_native.rlib"
if [[ -z "${REA_CORE:-}" ]]; then
  if [[ -f "$project_dir/rea_core/service.rs" ]]; then
    REA_CORE="$project_dir/rea_core/service.rs"
  elif [[ -f "$HOME/REA/core/service.rs" ]]; then
    REA_CORE="$HOME/REA/core/service.rs"
  fi
fi
if [[ -n "${REA_CORE:-}" && -f "$REA_CORE" ]]; then
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=16 \
    -C linker-features=-lld "$REA_CORE" -o "$rea_rlib"
elif [[ "${RLLM_ALLOW_REA_STUB:-0}" == "1" ]]; then
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$project_dir/core/rea_cabi_stub.rs" -o "$rea_rlib"
else
  printf 'build-units: REA core was not found at %s/rea_core/service.rs; refusing to link stub without RLLM_ALLOW_REA_STUB=1\n' "$project_dir" >&2
  exit 1
fi
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name client \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  -C linker-features=-lld --extern rea_native="$rea_rlib" \
  "$project_dir/core/console.rs" -o "$output"
printf 'console binary: %s
' "$output"
