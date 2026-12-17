# cheri-cap-explorer

Interactive compressed capability workbench for **RV64Y (`cc128r`)**, **RV32Y (`cc64r`)**, **CHERI-128 (`cc128`)**, and **Arm Morello (`cc128m`)**, powered by a freestanding `wasm32` build of [`CHERI-Alliance/cheri-compressed-cap`](https://github.com/CHERI-Alliance/cheri-compressed-cap).

## Features

- **Interactive Bit Layout**: Click any metadata bit to flip it live; hover or focus to inspect field ranges and values.
- **Representable Window Schematic**: Visualize `[Base, Top)` inside `[R_min, R_max)` with live address scrubbing and detag boundaries.
- **Decoded Bounds & Permissions**: Concentrate internals (`E`, `B/T`, `A/R`, `c_b/c_t`, `LCout/LMSB`, granularity), inline-editable `Mode` and `Type / Sealed` fields with pre-toggle invalidity warnings, and C-backed `legalize_permissions` (`Zylevels1` / `lvbits=0|1`).
- **Instruction Effect Simulator**: Step through `CADDI`, `SCADDR`, `SCBNDS`, `SCBNDSR`, `ACPERM`, `SCMODE`, and `SENTRY` with monotonicity/representability checks and XOR diffs.
- **Bounds Builder & Alignment Sweep**: Inspect `SCBNDS`/`SCBNDSR` rounding, padding overhead, `CRRL`/`CRAM`, and alignment granularity across allocation sizes.
- **XOR Diff & Batch Register Dump**: Diff against a reference capability or paste multi-register dumps to decode and inspect rows.

## Project Structure

```
index.html                       Semantic workbench shell (ES modules, zero bundler)
styles/main.css                  Full-bleed split-pane IDE theme (dark/light)
src/
  main.js                        State, event wiring, resizable splitters, theme toggle
  render.js                      DOM and SVG renderers
  wasm.js                        WASM loader and capability decode/bounds/perms API
  sim.js                         Instruction effect simulator and presets
  formats.js                     UI metadata layered over generated C constants
  format.js                      Bit ops, parsing, and formatting helpers
wasm/
  cheri-compressed-cap.env       Pinned cheri-compressed-cap repo and commit hash(es)
  cheri_wasm_api.c               Freestanding C wrapper over cheri-compressed-cap
  gen_constants.c                Emits src/generated/cc_constants.js from C headers
  build.sh                       Fetches pinned headers, builds WASM + JS constants
  shim/                          Minimal freestanding assert.h and string.h
tests/wasm.test.mjs              Node test suite across all 4 formats
```

No generated artifacts (`wasm/cheri_cap.wasm`, `src/generated/cc_constants.js`) are checked into git. Both are built from the pinned `cheri-compressed-cap` commit locally via `make wasm` and in CI via `.github/workflows/pages.yml`.

## Development

Requires `clang` + `lld` (for `--target=wasm32`), a host C compiler, Node.js, and Python 3. No npm dependencies.

```bash
make test   # fetches pinned cheri-compressed-cap, builds WASM + constants, runs tests
make dev    # builds if needed and serves on http://127.0.0.1:8765
```

To build against a local `cheri-compressed-cap` checkout instead of fetching:

```bash
CHERI_COMPRESSED_CAP_DIR=/path/to/cheri-compressed-cap make wasm
```
