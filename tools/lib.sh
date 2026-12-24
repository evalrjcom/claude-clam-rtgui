#!/bin/bash
# shared helpers (source this file)
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck disable=SC1091
. "$ROOT/deps.env"
die() { echo "error: $*" >&2; exit 1; }
# fetch URL SHA256 DEST : download once, refuse anything whose hash does not match (empty hash = refuse, never trust blindly)
fetch() {
  local url=$1 sha=$2 dest=$3
  [ -n "$sha" ] || die "no sha256 pinned for $url - run tools/bump_clamav.sh (or fill deps.env after checking the upstream release)"
  if [ ! -f "$dest" ] || [ "$(sha256sum "$dest" | cut -d' ' -f1)" != "$sha" ]; then
    mkdir -p "$(dirname "$dest")"; curl -fsSL --retry 3 --connect-timeout 20 -o "$dest.part" "$url"; mv "$dest.part" "$dest"
  fi
  [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ] || { rm -f "$dest"; die "sha256 mismatch for $url"; }
}
# highest-numbered clamgui_vN.cpp (filename versioning)
gui_src() {
  local f n best=-1 out=
  for f in "$ROOT"/clamgui/clamgui_v*.cpp; do
    n=${f##*/clamgui_v}; n=${n%.cpp}
    if [[ $n =~ ^[0-9]+$ ]] && ((10#$n > best)); then best=$((10#$n)); out=$f; fi
  done
  [ -n "$out" ] && printf '%s\n' "$out"
}
gui_ver() { basename "$(gui_src)" .cpp | sed 's/clamgui_v//'; }
