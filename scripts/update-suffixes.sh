#!/usr/bin/env bash
# Copies the public suffix rules out of the `psl` crate that Cargo.lock names, in
# the byte order that `uri/suffix.rs` searches. Run it after an update of `psl`:
# the tests of that module fail until the two agree.
set -euo pipefail
cd "$(dirname "$0")/.."

manifest=$(cargo metadata --locked --format-version 1 |
  node -p 'JSON.parse(require("fs").readFileSync(0)).packages.find((p) => p.name === "psl").manifest_path')
tr -d '\r' <"$(dirname "$manifest")/data/rules.txt" | sed '/^$/d' | LC_ALL=C sort -u \
  >crates/oriel-domain/src/uri/suffixes.txt
