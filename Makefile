PORT ?= 8765

GENERATED := wasm/cheri_cap.wasm src/generated/cc_constants.js

.PHONY: all wasm dev test dist clean

all: wasm

$(GENERATED): wasm/cheri_wasm_api.c wasm/gen_constants.c wasm/build.sh wasm/cheri-compressed-cap.env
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
	rm -rf dist wasm/cheri_cap.wasm src/generated
