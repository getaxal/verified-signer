#!/bin/bash

# Renders the diagram sources (*.dot) in this folder to PNG files beside them.
#
# Usage:
#   ./render.sh               every .dot in this folder
#   ./render.sh name.dot      just that one
#
# Needs Graphviz, for the `dot` command:
#   macOS:          brew install graphviz
#   Debian/Ubuntu:  sudo apt-get install graphviz
#
# The markdown pages embed the PNGs, not the sources, so commit a .dot and its .png together.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v dot >/dev/null 2>&1; then
    echo "dot not found. Install Graphviz (see the top of this script) and run this again." >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    sources=("$@")
else
    sources=("$DIR"/*.dot)
fi

for src in "${sources[@]}"; do
    # A bare file name means a source in this folder, wherever the script is run from.
    [ -f "$src" ] || src="$DIR/$src"

    if [ ! -f "$src" ]; then
        echo "No such diagram source: $src" >&2
        exit 1
    fi

    out="${src%.dot}.png"

    # 160 dpi keeps the text sharp on high-density screens. The white background is set in
    # each source, because a transparent PNG is unreadable on a dark page.
    dot -Tpng -Gdpi=160 "$src" -o "$out"

    echo "rendered $(basename "$out")"
done
