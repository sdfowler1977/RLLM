#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "$(dirname "$0")/.." && pwd)
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
output=${1:-"$project_dir/output/tools"}
mkdir -p "$output"
output=$(cd "$output" && pwd)
printf 'tools compiler: %s
' "$("$CLIENT_RUST/bin/rustc" --version)"
for tool in alignment readback checkpoint signature apk toolchain gate package harness elf_symbols manifest; do
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name "$tool" \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$project_dir/tools/$tool.rs" -o "$output/$tool"
  printf 'tool: %s
' "$output/$tool"
done
bash "$project_dir/tools/build-verification.sh" "$project_dir" "$(dirname "$output")/verification"
