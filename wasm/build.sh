#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=wasm/cheri-compressed-cap.env
source "$ROOT/wasm/cheri-compressed-cap.env"

CC_DIR="${CHERI_COMPRESSED_CAP_DIR:-$ROOT/third_party/cheri-compressed-cap}"
EXTRA_REVS="${CHERI_COMPRESSED_CAP_EXTRA_REVS:-${CHERI_COMPRESSED_CAP_EXTRA_REV:-}}"
PIN_STAMP="$CHERI_COMPRESSED_CAP_REPO|$CHERI_COMPRESSED_CAP_REV|$EXTRA_REVS"

STAMP_FILE="$CC_DIR/.pinned-rev"
CUR_STAMP=""
if [[ -f "$STAMP_FILE" ]]; then
  CUR_STAMP="$(cat "$STAMP_FILE")"
fi

if [[ ! -f "$CC_DIR/cheri_compressed_cap.h" || "$CUR_STAMP" != "$PIN_STAMP" ]]; then
  echo "Fetching cheri-compressed-cap ($CHERI_COMPRESSED_CAP_REV)..."
  rm -rf "$CC_DIR"
  mkdir -p "$CC_DIR"
  git init -q "$CC_DIR"
  git -C "$CC_DIR" remote add origin "$CHERI_COMPRESSED_CAP_REPO"
  if [[ -n "$EXTRA_REVS" ]]; then
    read -r -a EXTRA_ARR <<< "$EXTRA_REVS"
    git -C "$CC_DIR" fetch -q origin "$CHERI_COMPRESSED_CAP_REV" "${EXTRA_ARR[@]}"
    git -C "$CC_DIR" checkout -q "$CHERI_COMPRESSED_CAP_REV"
    for rev in "${EXTRA_ARR[@]}"; do
      git -C "$CC_DIR" -c user.name=CI -c user.email=ci@local merge -q --no-edit "$rev"
    done
  else
    git -C "$CC_DIR" fetch -q --depth=1 origin "$CHERI_COMPRESSED_CAP_REV"
    git -C "$CC_DIR" checkout -q FETCH_HEAD
  fi
  printf '%s' "$PIN_STAMP" > "$STAMP_FILE"
fi

CXX="${CXX:-clang++}"

"$CXX" --target=wasm32 -std=c++17 -nostdlib -fno-exceptions -fno-rtti -O2 -DNDEBUG \
  -Wall -Wextra \
  -I"$ROOT/wasm/shim" -I"$CC_DIR" \
  -Wl,--no-entry -Wl,--export-dynamic \
  -o "$ROOT/wasm/cheri_cap.wasm" "$ROOT/wasm/cheri_wasm_api.cpp"

ls -lh "$ROOT/wasm/cheri_cap.wasm"
