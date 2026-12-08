#!/bin/sh
# Build the RLLM host command and the standalone GUI, install desktop
# integration (icon, desktop entry) and the launcher command.
#
# The launcher vendors core/tls_client.rs byte for byte (state_crypto.rs is a
# trimmed vendored copy: the vault JSON glue and network key loading belong to
# the product core, not to this tool). The diff below is the drift gate: if
# core changes, the build fails until the vendored copy is refreshed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
core="$here/../core"

if ! diff -q "$core/tls_client.rs" "$here/tls_client.rs" >/dev/null 2>&1; then
    echo "launcher/tls_client.rs has drifted from core/tls_client.rs" >&2
    diff "$core/tls_client.rs" "$here/tls_client.rs" >&2 || true
    exit 1
fi

rustc_bin=${RUSTC:-rustc}
command -v "$rustc_bin" >/dev/null 2>&1 || rustc_bin="$HOME/.cargo/bin/rustc"
"$rustc_bin" --edition=2021 -O "$here/main.rs" -o "$HOME/.local/bin/RLLM"

# The standalone GUI is the Dazzle Linux projection carried in this repo;
# build it with cargo so the installed RLLM window matches the product source.
gui_projection="$here/../gui/targets/linux/projection"
cargo_bin=${CARGO:-cargo}
command -v "$cargo_bin" >/dev/null 2>&1 || cargo_bin="$HOME/.cargo/bin/cargo"
"$cargo_bin" build --release --manifest-path "$gui_projection/Cargo.toml"
mkdir -p "$HOME/.local/lib/RLLM"
install -m 0755 "$gui_projection/target/release/application" "$HOME/.local/lib/RLLM/RLLM-Gui"

for size in 16 24 32 48 64 128 256 512; do
    dir="$HOME/.local/share/icons/hicolor/${size}x${size}/apps"
    mkdir -p "$dir"
    cp "$here/icons/hicolor/${size}x${size}/apps/rllm.png" "$dir/rllm.png"
done
mkdir -p "$HOME/.local/share/applications"
cp "$here/rllm.desktop" "$HOME/.local/share/applications/rllm.desktop"
command -v desktop-file-validate >/dev/null 2>&1 && desktop-file-validate "$HOME/.local/share/applications/rllm.desktop"
echo "RLLM built and installed; run: RLLM update"