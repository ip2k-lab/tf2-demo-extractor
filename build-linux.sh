#!/usr/bin/env bash
# Build against an existing Linux libopus; never installs system packages.
# Only the `wav` feature links libopus, e.g. `./build-linux.sh --release --features wav`;
# a plain `cargo build` needs neither this helper nor libopus.
set -euo pipefail
cd "$(dirname "$0")"
test "$(uname -s)" = Linux || { echo 'Linux build helper requires Linux' >&2; exit 1; }
mkdir -p build-support/lib
opus_library=$(ldconfig -p | awk '/libopus.so.0 .*=>/ {print $NF; exit}')
test -f "$opus_library" || { echo 'Existing libopus.so.0 required' >&2; exit 1; }
ln -sfn "$opus_library" build-support/lib/libopus.so
export LIBOPUS_NO_PKG=1 LIBOPUS_LIB_DIR="$PWD/build-support" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo build --locked "$@"
