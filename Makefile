PYTHON ?= python3
CARGO_TARGET_DIR ?= target
DIST_DIR ?= dist

.PHONY: fmt check test test-rust test-go test-python smoke-cli test-node build-deno test-deno test-docker
.PHONY: dist dist-cli check-dist test-dist dist-oci

fmt:
	cargo fmt --all
	gofmt -w bindings/go/southpaw/*.go examples/languages/go/*.go

check:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	go -C bindings/go vet ./...
	test -z "$$(gofmt -l bindings/go/southpaw examples/languages/go)"
	PYTHONPATH=bindings/python $(PYTHON) -B -c "import southpaw"

test: test-rust test-go test-python smoke-cli

test-rust:
	cargo test --workspace --locked

test-go:
	go -C bindings/go test ./...

test-python:
	$(PYTHON) -B -m unittest discover -s bindings/python/tests

smoke-cli:
	cargo build --locked -p southpaw-cli
	PYTHONPATH=bindings/python $(PYTHON) -B tests/smoke.py "$(abspath $(CARGO_TARGET_DIR))/debug/southpaw"
	PATH="$(abspath $(CARGO_TARGET_DIR))/debug:$$PATH" SOUTHPAW_MODE=warn go -C examples/languages/go run .

test-node:
	node bindings/node/build.mjs
	node bindings/node/test.mjs
	bun bindings/node/test.mjs

build-deno:
	cargo build --locked --release -p southpaw-deno-wasm --target wasm32-unknown-unknown
	wasm-bindgen --target deno --out-dir bindings/deno/pkg "$(CARGO_TARGET_DIR)/wasm32-unknown-unknown/release/southpaw_deno_wasm.wasm"

test-deno: build-deno
	deno test --no-prompt --allow-net=127.0.0.1 --allow-read=bindings/deno/pkg bindings/deno/mod_test.ts
	$(PYTHON) -B tests/deno.py

test-docker:
	$(PYTHON) -B tests/docker.py

check-dist:
	$(PYTHON) -B tools/dist.py
	$(PYTHON) -B -m unittest discover -s tools -p 'test_*.py'

dist-cli: check-dist
	$(PYTHON) -B tools/dist.py --cli-only --out "$(DIST_DIR)/cli"

dist: check-dist
	$(PYTHON) -B tools/dist.py --out "$(DIST_DIR)/packages"

test-dist: dist
	$(PYTHON) -B tests/distribution.py "$(DIST_DIR)/packages"

dist-oci:
	$(PYTHON) -B tools/oci.py "$(DIST_DIR)"
