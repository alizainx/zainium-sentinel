# zsentinel task runner. Run `just` to see the list.

default:
    @just --list

# one-time: the eBPF linker and a nightly toolchain with rust-src
setup:
    cargo install bpf-linker
    rustup toolchain install nightly --component rust-src

# build the eBPF probe (needs nightly + build-std)
ebpf:
    cargo +nightly build --manifest-path sentinel-ebpf/Cargo.toml \
        --target bpfel-unknown-none -Z build-std=core --release

# build the userland (everything except the eBPF probe)
userland:
    cargo build --workspace --exclude sentinel-ebpf --release

# build just the CLI binary
cli:
    cargo build --release --package zsentinel-cli

# build the probe, then the userland
build: ebpf userland

# format the whole workspace
fmt:
    cargo fmt --all

# check formatting without changing files (used by CI)
fmt-check:
    cargo fmt --all -- --check

# lint the userland, warnings are errors
clippy:
    cargo clippy --workspace --exclude sentinel-ebpf --all-targets -- -D warnings

# run the tests
test:
    cargo test --workspace --exclude sentinel-ebpf
