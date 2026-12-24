PORT ?= 8765

GENERATED := wasm/cheri_cap.wasm

.PHONY: all wasm dev test dist clean

all: wasm

$(GENERATED): wasm/cheri_wasm_api.cpp wasm/build.sh wasm/cheri-compressed-cap.env wasm/shim/assert.h wasm/shim/string.h
	bash wasm/build.sh

wasm:
	bash wasm/build.sh

dev: $(GENERATED)
	python3 -m http.server $(PORT) --bind 127.0.0.1

test: $(GENERATED)
	node tests/wasm.test.mjs

dist: $(GENERATED)
	node scripts/dist.mjs

clean:
	rm -rf dist wasm/cheri_cap.wasm
