#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "${1:?project root}" && pwd)
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
output=${2:-"$project_dir/output/verification"}
mkdir -p "$output"
shopt -s nullglob
for built in "$output"/*; do
  [[ -f "$built" ]] || continue
  [[ -f "$project_dir/verification/$(basename "$built").rs" ]] || rm -f "$built"
done
twins=("$project_dir"/verification/*.rs)
if [[ ${#twins[@]} -eq 0 ]]; then
  printf 'verification twins: none
'
  exit 0
fi
printf 'verification compiler: %s
' "$("$CLIENT_RUST/bin/rustc" --version)"
for source in "${twins[@]}"; do
  name=$(basename "$source" .rs)
  if [[ "$name" == "assess_json" || "$name" == "tool_session" ]]; then
    continue
  fi
  rm -f "$output/$name"
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name "$name" \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    -C linker-features=-lld "$source" -o "$output/$name"
  printf 'twin: %s
' "$output/$name"
done
