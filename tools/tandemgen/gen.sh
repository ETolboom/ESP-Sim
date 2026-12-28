#!/bin/sh
# Regenerates the simulated Tandem pump's message codec and its test vectors
# from faketandem (github.com/jwoglom/faketandem), the Go emulator it follows:
#   crates/espsim-tandem/src/msgs.rs
#   crates/espsim-tandem/tests/generated/golden_msgs.rs
#   crates/espsim-tandem/tests/generated/golden_tandem.rs
# With -check it generates nothing: it runs the Rust pump against faketandem, live.
# With -show <session> it prints that session as faketandem answers it.
# Clones faketandem at the commit below into .cache/faketandem (ignored by
# git). FAKETANDEM_DIR=<checkout> uses that checkout instead, as it is.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
UP="$ROOT/.cache/faketandem"
COMMIT=bc79c33cdb21e8e2de08cb0ea04f891b4bf8b986

mkdir -p "$ROOT/.cache"
if [ -n "${FAKETANDEM_DIR:-}" ]; then
    rm -rf "$UP"
    ln -s "$(cd "$FAKETANDEM_DIR" && pwd)" "$UP"
else
    if [ -L "$UP" ]; then
        rm "$UP"
    fi
    if [ ! -d "$UP/.git" ]; then
        git clone -q https://github.com/jwoglom/faketandem "$UP"
    fi
    git -C "$UP" fetch -q origin "$COMMIT" 2>/dev/null || true
    git -C "$UP" checkout -q "$COMMIT"
fi

cd "$ROOT/tools/tandemgen"
go mod tidy >/dev/null 2>&1 || go mod tidy
if [ "${1:-}" = "-check" ]; then
    cargo build --offline --manifest-path "$ROOT/Cargo.toml" -p espsim-tandem --features std --bin tandem_stdio
    go run . -check "$ROOT/target/debug/tandem_stdio"
elif [ "${1:-}" = "-show" ]; then
    go run . -show "$2"
else
    go run . -root "$ROOT"
fi
