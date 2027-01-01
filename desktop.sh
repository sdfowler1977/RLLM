#!/usr/bin/env bash
set -euo pipefail
export RLLM_BUILD_UTC="${RLLM_BUILD_UTC:-$(date -u +%Y-%m-%d__%H-%M-%SZ)}"
project_dir=$(cd "$(dirname "$0")" && pwd)
if [[ -z "${REA_CORE:-}" ]]; then
  if [[ -f "$project_dir/rea_core/service.rs" ]]; then
    REA_CORE="$project_dir/rea_core/service.rs"
  elif [[ -f "$HOME/REA/core/service.rs" ]]; then
    REA_CORE="$HOME/REA/core/service.rs"
  else
    printf '%s\n' "REA core was not found at $project_dir/rea_core/service.rs or $HOME/REA/core/service.rs. Set REA_CORE to REA's core/service.rs." >&2
    exit 1
  fi
fi
if [[ ! -f "$REA_CORE" ]]; then
  printf '%s\n' "REA core was not found at $REA_CORE. Set REA_CORE to the REA clone's core/service.rs." >&2
  exit 1
fi
: "${CLIENT_RUST:?Set CLIENT_RUST to the Rust toolchain directory}"
export PATH="${HOME}/.cargo/bin:${CLIENT_RUST}/bin:${PATH:-}"
output=${RLLM_DESKTOP_OUT:-"$project_dir/output/desktop"}
link_root=${RLLM_LINUX_LINK_LIBS:-"$HOME/RLLM-linux-linklibs"}
mkdir -p "$output/linux/x86_64" "$output/linux/aarch64"
rustc_bin="$CLIENT_RUST/bin/rustc"
host=$("$rustc_bin" -vV | awk '/^host: / { print $2 }')
if command -v rustup >/dev/null 2>&1; then
  rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
fi
build_target() {
  local arch=$1
  local target=$2
  local dest="$output/linux/$arch/RLLM-Desktop"
  # A target-specific link directory can supply X11 and any sysroot libraries.
  local linklibs=()
  if [[ -d "$link_root/$arch" ]]; then
    # -L covers -l search only; a vendored library's own DT_NEEDED entries
    # resolve through -rpath-link, so transitive deps (libX11 -> libxcb -> ...)
    # are found at link time without embedding a runtime path.
    linklibs=(-L "native=$link_root/$arch" -C "link-arg=-Wl,-rpath-link,$link_root/$arch")
  fi
  # Stable rejects linker-features on aarch64-unknown-linux-gnu, so that target
  # keeps the toolchain default. Other targets still opt out of the self-contained linker.
  local rea_rlib="$output/linux/$arch/librea_native.rlib"
  LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
    "$rustc_bin" --edition=2021 --crate-name rea_native --crate-type rlib \
    --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=16 \
    --target "$target" "$REA_CORE" -o "$rea_rlib"
  if [[ "$target" == "aarch64-unknown-linux-gnu" ]]; then
    LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
      "$rustc_bin" --edition=2021 --crate-name client --crate-type bin \
      --extern rea_native="$rea_rlib" \
      "${linklibs[@]}" \
      --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=16 \
      -C "linker=${RLLM_AARCH64_LINKER:-aarch64-linux-gnu-gcc}" --target "$target" \
      "$project_dir/core/desktop.rs" -o "$dest"
  else
    LD_LIBRARY_PATH="$CLIENT_RUST/lib:${LD_LIBRARY_PATH:-}" \
      "$rustc_bin" --edition=2021 --crate-name client --crate-type bin \
      --extern rea_native="$rea_rlib" \
      "${linklibs[@]}" \
      --remap-path-prefix "$project_dir=RLLM" -C opt-level=2 -C codegen-units=16 \
      -C linker-features=-lld --target "$target" \
      "$project_dir/core/desktop.rs" -o "$dest"
  fi
  printf '%s\n' "$dest"
  if [[ "$host" == "$target" ]]; then
    cp "$dest" "$output/RLLM-Desktop"
    printf '%s\n' "$output/RLLM-Desktop"
  fi
}
case "${RLLM_DESKTOP_ARCH:-all}" in
  x86_64) build_target x86_64 x86_64-unknown-linux-gnu ;;
  aarch64) build_target aarch64 aarch64-unknown-linux-gnu ;;
  *)
    build_target x86_64 x86_64-unknown-linux-gnu
    build_target aarch64 aarch64-unknown-linux-gnu
    ;;
esac
