# zsentinel task runner. Run `just` to see the list.

default:
    @just --list

# The probe is built with the normal (stable) rustc: RUSTC_BOOTSTRAP=1 allows
# -Z build-std, which compiles `core` for the BPF target from rust-src.
# bpf-linker must use the same LLVM major as rustc (`rustc -vV`).

# bpf-linker comes prebuilt (needs: cargo install cargo-binstall), so its
# LLVM matches current stable.

# one-time on a rustup system: rust-src and bpf-linker
setup:
    rustup component add rust-src
    cargo binstall -y bpf-linker

# one-time on Zainium OS: rust-src from zex, bpf-linker built for the system's LLVM 22
setup-zainium:
    @test -d "$(rustc --print sysroot)/lib/rustlib/src/rust/library" || { echo "rust-src is missing: elevate zex install rust-src" >&2; exit 1; }
    cargo install bpf-linker --no-default-features --features llvm-22

# build the eBPF probe
ebpf:
    RUSTC_BOOTSTRAP=1 cargo build --package sentinel-ebpf \
        --target bpfel-unknown-none -Z build-std=core --release

# build the userland, with `zsentinel watch` (needs `just ebpf` first)
userland:
    cargo build --release --features zsentinel/watch

# build the CLI without `watch` (no eBPF toolchain needed)
cli:
    cargo build --release

# build the probe, then the userland
build: ebpf userland

local := env_var('HOME') / ".local"
version := `sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1`
pkg := "zsentinel-" + version + "-" + arch() + "-linux"

# By default everything goes in ~/.local, for your user, on every distro and
# on Zainium OS (where /overlayer/syshub is sealed and only zex writes to
# it). guard finds the policies there by name: `zsentinel guard -p ai-agent`.
# Give a folder to install somewhere else: `just install /opt/zsentinel`.

# install zsentinel in DIR/bin and the policies in DIR/share/zsentinel (DIR: ~/.local)
install dir=local:
    @test -x target/release/zsentinel || { echo "no target/release/zsentinel: run just build first" >&2; exit 1; }
    install -Dm755 target/release/zsentinel "{{dir}}/bin/zsentinel"
    install -Dm644 -t "{{dir}}/share/zsentinel/policies" policies/*.toml
    @echo "installed {{dir}}/bin/zsentinel, policies in {{dir}}/share/zsentinel/policies"

# remove what `just install DIR` put in DIR (DIR: ~/.local)
uninstall dir=local:
    rm -f "{{dir}}/bin/zsentinel"
    rm -f "{{dir}}/share/zsentinel/policies/"*.toml
    rmdir "{{dir}}/share/zsentinel/policies"
    -rmdir "{{dir}}/share/zsentinel" 2>/dev/null

# build everything, then pack dist/: the binary with the policies, the source, SHA256SUMS
release: build
    rm -rf dist
    mkdir -p "dist/{{pkg}}"
    cp target/release/zsentinel README.md LICENSE-MIT LICENSE-APACHE "dist/{{pkg}}/"
    cp -r policies "dist/{{pkg}}/"
    tar czf "dist/{{pkg}}.tar.gz" -C dist "{{pkg}}"
    git archive --format=tar.gz --prefix="zsentinel-{{version}}/" -o "dist/zsentinel-{{version}}-src.tar.gz" HEAD
    cd dist && sha256sum *.tar.gz > SHA256SUMS
    @echo "dist/{{pkg}}.tar.gz, dist/zsentinel-{{version}}-src.tar.gz and dist/SHA256SUMS are ready"

# format the whole workspace
fmt:
    cargo fmt --all

# check formatting without changing files (used by CI)
fmt-check:
    cargo fmt --all -- --check

# lint the userland, warnings are errors
clippy:
    cargo clippy --all-targets -- -D warnings

# run the tests
test:
    cargo test
