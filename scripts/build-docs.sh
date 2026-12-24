#!/usr/bin/env bash
# Builds rustdoc and the Org-mode Sphinx site under docs/build/html/.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

target=$(cargo metadata --locked --format-version 1 --no-deps |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')

copy_rustdoc() {
    export RUSTDOCFLAGS="-D warnings"
    rm -rf "$target/doc"
    cargo doc --locked --no-deps -p rfc9162 -p rfc9162-tiles -p rfc9162-log
    rm -rf "$root/docs/build/html/api"
    mkdir -p "$root/docs/build/html/api"
    cp -a "$target/doc/." "$root/docs/build/html/api/"
    cp "$root/docs/tools/api-index.html" "$root/docs/build/html/api/index.html"
    python3 "$root/docs/tools/api_controls.py" "$root/docs/build/html/api"
}

if [[ "${1:-}" == "--rustdoc-only" ]]; then
    copy_rustdoc
    exit 0
fi

bash "$root/scripts/regen-doc-output.sh"
pixi run -e docs docbld
