#!/usr/bin/env bash
# Builds the unit-test binary that the sanctioned runner measures:
#   output/tools/gate output/units
# A bare `rustc --test` summary is not the measurement; the runner's
# "Rust cases passed: N/M; isolated application cases: K" line is.
set -euo pipefail
project_dir=$(cd "$(dirname "$0")/.." && pwd)
REA_CORE=${REA_CORE:-/mnt/c/Users/sdfow/AppData/Local/Cursor/AgentStores/cursor_agent_stores/u406651632/files/cursor-rea/core/service.rs}
if [[ ! -f "$REA_CORE" ]]; then
  printf '%s\n' "REA core was not found at $REA_CORE. Set REA_CORE to the REA clone's core/service.rs." >&2
  exit 1
fi
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
output=${1:-"$project_dir/output/units-pinned"}
lib="$(dirname "$output")/units-lib"
mkdir -p "$(dirname "$output")" "$lib"
printf 'units compiler: %s\n' "$("$CLIENT_RUST/bin/rustc" --version)"
# The linked REA build asks the linker for the ssl and crypto library names. The
# product serves those entry points itself (core/tls_library.rs), so these
# archives only answer the name lookup and no outside library is linked.
printf '!<arch>\n' > "$lib/libssl.a"
printf '!<arch>\n' > "$lib/libcrypto.a"
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$CLIENT_RUST/bin/rustc" --edition=2021 --crate-name rea_native --crate-type rlib \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  "$REA_CORE" -o "$lib/librea_native.rlib"
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$CLIENT_RUST/bin/rustc" --test --edition=2021 --crate-name client \
  --extern rea_native="$lib/librea_native.rlib" -L "$lib" \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  -C linker-features=-lld "$project_dir/core/console.rs" -o "$output"
printf 'unit binary: %s\n' "$output"
