#!/usr/bin/env bash
# Synchronizes the embedded REA core inside RLLM (rea_core/) with the parallel
# standalone REA repository ($HOME/REA/core/) so both builds stay 1:1.
set -euo pipefail
project_dir=$(cd "$(dirname "$0")/.." && pwd)
rea_repo=${1:-"${REA_REPO:-$HOME/REA}"}
src="$rea_repo/core"
dst="$project_dir/rea_core"

if [[ ! -f "$src/service.rs" ]]; then
  printf 'REA source not found at %s/service.rs\n' "$src" >&2
  exit 1
fi

mkdir -p "$dst"
rsync -a --delete --delete-excluded \
  --exclude '*.o' \
  --exclude '*.rlib' \
  --exclude '*.rmeta' \
  --exclude '*.bak*' \
  --exclude '*.orig' \
  --exclude '*.tmp' \
  --exclude '*.log' \
  --exclude '*.swp' \
  --exclude 'target/' \
  --exclude 'scratch/' \
  --exclude 'bloat/' \
  "$src/" "$dst/"

# Keep PARITY.txt beside rea_core for reference/parity verification if present.
if [[ -f "$rea_repo/PARITY.txt" ]]; then
  cp "$rea_repo/PARITY.txt" "$dst/PARITY.txt"
fi

tool_count=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["tools"]))' "$dst/mcp_catalog.json")
rev=$(git -C "$rea_repo" rev-parse --short HEAD 2>/dev/null || echo "unknown")
printf 'Synced rea_core from %s (%s): %s catalog tools\n' "$src" "$rev" "$tool_count"
