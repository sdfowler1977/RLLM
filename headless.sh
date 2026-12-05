#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "$(dirname "$0")" && pwd)
REA_CORE=${REA_CORE:-/mnt/c/Users/sdfow/AppData/Local/Cursor/AgentStores/cursor_agent_stores/u406651632/files/cursor-rea/core/service.rs}
if [[ ! -f "$REA_CORE" ]]; then
  printf '%s\n' "REA core was not found at $REA_CORE. Set REA_CORE to the REA clone's core/service.rs." >&2
  exit 1
fi
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
out="$project_dir/output/headless"
lib="$out/lib"
mkdir -p "$out" "$lib"
# The linked REA build asks the linker for the ssl and crypto library names. The
# product serves those entry points itself (core/tls_library.rs), so these
# archives only answer the name lookup and no outside library is linked.
printf '!<arch>\n' > "$lib/libssl.a"
printf '!<arch>\n' > "$lib/libcrypto.a"
rustc_bin="$CLIENT_RUST/bin/rustc"
host=$("$rustc_bin" -vV | awk '/^host: / { print $2 }')
renameat2_object=""
if [[ "$host" == *musl* ]]; then
  # Bundled musl has no renameat2. The object performs the syscall and sets errno.
  "$rustc_bin" --edition=2021 --crate-name musl_renameat2 --crate-type lib --emit=obj \
    -C opt-level=2 -C panic=abort -C debug-assertions=off --target "$host" \
    "$project_dir/platform/windows/musl_renameat2.rs" -o "$out/musl_renameat2.o"
  renameat2_object="-C link-arg=$out/musl_renameat2.o"
fi
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$rustc_bin" --edition=2021 --crate-name rea_native --crate-type rlib \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  "$REA_CORE" -o "$out/librea_native.rlib"
LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
  "$rustc_bin" --edition=2021 --crate-name client --crate-type bin \
  --extern rea_native="$out/librea_native.rlib" -L "$lib" $renameat2_object \
  --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
  -C linker-features=-lld "$project_dir/core/console.rs" -o "$out/RLLM"
printf '%s\n' "$out/RLLM"
