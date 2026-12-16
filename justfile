# zsentinel task runner. Run `just` to see the list.

default:
    @just --list

# The probe is built with the normal (stable) rustc: RUSTC_BOOTSTRAP=1 allows
# -Z build-std, which compiles `core` for the BPF target from rust-src.
# bpf-linker must use the same LLVM major as rustc (`rustc -vV`).

# one-time on a rustup system: rust-src, and a prebuilt bpf-linker whose
# LLVM matches current stable (needs: cargo install cargo-binstall)
setup:
    rustup component add rust-src
    cargo binstall -y bpf-linker

# Zainium's rustc has LLVM 22 and no rust-src package: fetch rust-src for
# this exact rustc (sha256 checked) and build bpf-linker against LLVM 22.

# one-time on Zainium OS: rust-src for the system rustc, bpf-linker for LLVM 22
setup-zainium:
    #!/overlayer/syshub/bin/sh
    set -eu
    v=$(rustc -V | cut -d' ' -f2)
    d="$HOME/.local/share/zsentinel"
    mkdir -p "$d/rust-src-$v" "$d/bpf-sysroot/lib/rustlib"
    cd "$d/rust-src-$v"
    curl -sSLf -o rust-src.tar.xz "https://static.rust-lang.org/dist/rust-src-$v.tar.xz"
    curl -sSLf -o rust-src.tar.xz.sha256 "https://static.rust-lang.org/dist/rust-src-$v.tar.xz.sha256"
    echo "$(cut -d' ' -f1 rust-src.tar.xz.sha256)  rust-src.tar.xz" | sha256sum -c
    tar -xJf rust-src.tar.xz
    sysroot=$(rustc --print sysroot)
    host=$(rustc -vV | sed -n 's/^host: //p')
    ln -sfn "$sysroot/lib/rustlib/$host" "$d/bpf-sysroot/lib/rustlib/$host"
    ln -sfn "$d/rust-src-$v/rust-src-$v/rust-src/lib/rustlib/src" "$d/bpf-sysroot/lib/rustlib/src"
    printf '#!/overlayer/syshub/bin/sh\nexec %s --sysroot %s "$@"\n' "$(command -v rustc)" "$d/bpf-sysroot" > "$d/rustc-bpf"
    chmod +x "$d/rustc-bpf"
    cargo install bpf-linker --no-default-features --features llvm-22

zainium_rustc := env_var('HOME') / ".local/share/zsentinel/rustc-bpf"

# build the eBPF probe (uses the rustc wrapper from setup-zainium if present)
ebpf:
    RUSTC="$([ -x '{{zainium_rustc}}' ] && echo '{{zainium_rustc}}' || echo rustc)" \
    RUSTC_BOOTSTRAP=1 cargo build --package sentinel-ebpf \
        --target bpfel-unknown-none -Z build-std=core --release

# build the userland, with `zsentinel watch` (needs `just ebpf` first)
userland:
    cargo build --release --features zsentinel-cli/watch

# build the CLI without `watch` (no eBPF toolchain needed)
cli:
    cargo build --release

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
    cargo clippy --all-targets -- -D warnings

# run the tests
test:
    cargo test
