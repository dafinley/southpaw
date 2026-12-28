PYTHON ?= python3
CARGO_TARGET_DIR ?= target

.PHONY: fmt check test test-rust test-go test-python smoke-cli test-node build-deno test-deno test-docker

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
