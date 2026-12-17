#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=wasm/cheri-compressed-cap.env
source "$ROOT/wasm/cheri-compressed-cap.env"

CC_DIR="${CHERI_COMPRESSED_CAP_DIR:-$ROOT/third_party/cheri-compressed-cap}"

if [[ ! -f "$CC_DIR/cheri_compressed_cap.h" ]]; then
  echo "Fetching cheri-compressed-cap ($CHERI_COMPRESSED_CAP_REV)..."
  mkdir -p "$(dirname "$CC_DIR")"
  git init -q "$CC_DIR"
  git -C "$CC_DIR" remote add origin "$CHERI_COMPRESSED_CAP_REPO"
  if [[ -n "${CHERI_COMPRESSED_CAP_EXTRA_REV:-}" ]]; then
    git -C "$CC_DIR" fetch -q origin "$CHERI_COMPRESSED_CAP_REV" "$CHERI_COMPRESSED_CAP_EXTRA_REV"
    git -C "$CC_DIR" checkout -q "$CHERI_COMPRESSED_CAP_REV"
    git -C "$CC_DIR" -c user.name=CI -c user.email=ci@local merge -q --no-edit "$CHERI_COMPRESSED_CAP_EXTRA_REV"
  else
    git -C "$CC_DIR" fetch -q --depth=1 origin "$CHERI_COMPRESSED_CAP_REV"
    git -C "$CC_DIR" checkout -q FETCH_HEAD
  fi
fi

CLANG="${CLANG:-clang}"
HOST_CC="${HOST_CC:-cc}"

# 1. Build freestanding wasm32 binary
"$CLANG" --target=wasm32 -nostdlib -O2 -DNDEBUG \
  -I"$ROOT/wasm/shim" -I"$CC_DIR" \
  -Wl,--no-entry -Wl,--export-dynamic \
  -o "$ROOT/wasm/cheri_cap.wasm" "$ROOT/wasm/cheri_wasm_api.c"

# 2. Generate src/generated/cc_constants.js directly from C headers
mkdir -p "$ROOT/src/generated"
GEN_BIN="$(mktemp)"
trap 'rm -f "$GEN_BIN"' EXIT
"$HOST_CC" -O2 -I"$CC_DIR" -o "$GEN_BIN" "$ROOT/wasm/gen_constants.c"
"$GEN_BIN" > "$ROOT/src/generated/cc_constants.js"

ls -lh "$ROOT/wasm/cheri_cap.wasm" "$ROOT/src/generated/cc_constants.js"
