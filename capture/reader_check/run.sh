#!/usr/bin/env bash
# Runs the kit's OpenTelemetry reader over a collector output file, on a machine with the kit's
# Rust toolchain, and prints its counts only (no row).
#   capture/reader_check/run.sh <kit-workspace-copy> <file-or-folder>
# <kit-workspace-copy> is a scratch copy of the kit's Cargo workspace (kit/);
# this crate is copied into its crates/ there, never into the
# repository's kit/. Cargo.lock gains this crate's own entry; every other version stays locked.
set -euo pipefail
kit=$1
input=$(realpath "$2")
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$kit/crates/capture-reader-check"
cp "$here/Cargo.toml" "$kit/crates/capture-reader-check/"
cp -r "$here/src" "$kit/crates/capture-reader-check/"
cd "$kit"
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$kit/target"} \
  "$HOME/.cargo/bin/cargo" run --quiet --package capture-reader-check -- "$input"
