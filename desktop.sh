#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd "$(dirname "$0")" && pwd)
REA_CORE=${REA_CORE:-C:/Users/sdfow/AppData/Local/Cursor/AgentStores/cursor_agent_stores/u406651632/files/cursor-rea/core/service.rs}
if [[ ! -f "$REA_CORE" ]]; then
  printf '%s\n' "REA core was not found at $REA_CORE. Set REA_CORE to the REA clone's core/service.rs." >&2
  exit 1
fi
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
export PATH="${HOME}/.cargo/bin:${CLIENT_RUST}/bin:${PATH:-}"
mkdir -p "$project_dir/output/desktop/linux/x86_64" "$project_dir/output/desktop/linux/aarch64"
rustc_bin="$CLIENT_RUST/bin/rustc"
host=$("$rustc_bin" -vV | awk '/^host: / { print $2 }')
if command -v rustup >/dev/null 2>&1; then
  rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
fi
build_target() {
  local arch=$1
  local target=$2
  local dest="$project_dir/output/desktop/linux/$arch/RLLM-Desktop"
  # The linked REA build asks the linker for the ssl and crypto library names. The
  # product serves those entry points itself (core/tls_library.rs), so these
  # archives only answer the name lookup and no outside library is linked.
  local lib="$project_dir/output/desktop/linux/$arch/lib"
  mkdir -p "$lib"
  printf '!<arch>\n' > "$lib/libssl.a"
  printf '!<arch>\n' > "$lib/libcrypto.a"
  # Stable rejects linker-features on aarch64-unknown-linux-gnu, so that target
  # keeps the toolchain default. Other targets still opt out of the self-contained linker.
  local rea_rlib="$project_dir/output/desktop/linux/$arch/librea_native.rlib"
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$rustc_bin" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
    --target "$target" "$REA_CORE" -o "$rea_rlib"
  if [[ "$target" == "aarch64-unknown-linux-gnu" ]]; then
    LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
      "$rustc_bin" --edition=2021 --crate-name client --crate-type bin \
      --extern rea_native="$rea_rlib" -L "$lib" \
      --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
      --target "$target" \
      "$project_dir/core/desktop.rs" -o "$dest"
  else
    LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
      "$rustc_bin" --edition=2021 --crate-name client --crate-type bin \
      --extern rea_native="$rea_rlib" -L "$lib" \
      --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=1 \
      -C linker-features=-lld --target "$target" \
      "$project_dir/core/desktop.rs" -o "$dest"
  fi
  printf '%s\n' "$dest"
  if [[ "$host" == "$target" ]]; then
    cp "$dest" "$project_dir/output/desktop/RLLM-Desktop"
    printf '%s\n' "$project_dir/output/desktop/RLLM-Desktop"
  fi
}
build_target x86_64 x86_64-unknown-linux-gnu
build_target aarch64 aarch64-unknown-linux-gnu
