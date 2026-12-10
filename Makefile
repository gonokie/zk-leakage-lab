.PHONY: fmt lint test bench figures all

fmt:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace --release

bench:
	cargo run --release -p zk-leakage-lab -- run-all

figures:
	python3 scripts/plot_results.py

all: fmt lint test bench figures
