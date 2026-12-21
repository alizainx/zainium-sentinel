# zsentinel

zsentinel runs a program with only the folders and ports you give it. I use
it for AI coding agents and build scripts. The kernel does the enforcing
(Landlock and seccomp): no container, no daemon, no root, one Rust binary.

```console
$ cd ~/my-project
$ zsentinel run claude
zsentinel: policy "claude" enforced (Landlock ABI 11)
zsentinel: workspace /home/you/my-project
```

Claude keeps its login and settings, and can change this project and its
own ~/.claude. The rest of your home, /tmp, ~/.ssh, the D-Bus session bus
and other agents' files are closed to it.

## Commands

| Command | What it does |
|---|---|
| `zsentinel run claude` | run a program under the policy named after it |
| `zsentinel run -p build -- cargo build` | pick the policy by name or path |
| `zsentinel run -C ~/proj codex` | use another project folder |
| `zsentinel check` | try 12 known escapes and show which are blocked |
| `zsentinel list` | show the installed policies |
| `zsentinel init --agent -o my.toml` | write a starter policy for this machine |
| `zsentinel watch -p claude -- claude` | log every file, exec and connect (root) |
| `zsentinel learn -p claude -o new.toml -- claude` | watch, then write a policy from it (root) |

Everything after the program name goes to the program, so
`zsentinel run claude -p "hi"` passes `-p "hi"` to Claude. The old names
`guard`, `verify` and `init-policy` still work.

## Agent policies

| `-p` | Agent | Its own folders |
|---|---|---|
| `claude` | Claude Code | ~/.claude, ~/.claude.json |
| `codex` | OpenAI Codex CLI | ~/.codex |
| `gemini` | Gemini CLI | ~/.gemini, ~/.agents |
| `opencode` | opencode | its XDG folders, ~/.opencode/bin |
| `aider` | aider | ~/.aider |
| `cursor-agent` | Cursor CLI | ~/.cursor, ~/.config/cursor |
| `goose` | goose | its XDG folders, ~/.agents |
| `copilot` | GitHub Copilot CLI | ~/.copilot, ~/.cache/copilot |
| `qwen` | Qwen Code | ~/.qwen |

Each agent sees only its own folders, so none can read another's login.
Only the Claude policy has been tried with the real agent; the others come
from each agent's docs and source, and CI checks they stay apart. Log in
once outside the sandbox, since logins listen on a localhost port.

Other policies: `ai-agent` (Zainium) and `ai-agent-linux` give an agent
its own workspace and HOME, `build` is for builds, `read-only` for tools
that shouldn't write anything.

## Install

Build it (see below), then:

```sh
just install        # ~/.local/bin/zsentinel and ~/.local/share/zsentinel/policies
zsentinel check
```

Your own policies go in ~/.config/zsentinel/policies. `just install DIR`
installs somewhere else, `just uninstall` removes it, and `just release`
packs a release into `dist/`.

The 0.1.0 binary on the
[releases page](https://github.com/alizainx/zainium-sentinel/releases) is
older than these commands: it has `guard`, `verify` and `watch` only.

## Requirements

Linux 6.7 or newer. Newer kernels close more:

| Kernel | Landlock ABI | Adds |
|---|---|---|
| 6.7 | 4 | files and TCP ports |
| 6.12 | 6 | signals and abstract sockets stay inside |
| 7.1 | 9 | outside unix sockets blocked (D-Bus, `systemd-run --user`) |
| 7.2 | 10 | UDP limited to the listed ports |

Agent policies need 7.1. On older kernels zsentinel lists what stays open
and stops unless you pass `--allow-weaker`.

watch and learn need root (unprivileged BPF is off on most distros), BTF
and cgroup v2. The program still runs as you. sudo and elevate don't search
~/.local/bin, so give full paths:
`elevate ~/.local/bin/zsentinel watch -p claude -- "$(command -v claude)"`.

## Building

Without watch, plain cargo is enough (Rust 1.85+): `cargo build --release`.
With watch you also need `just`, `rust-src` and a `bpf-linker` on the same
LLVM version as rustc.

### Debian 13 / Ubuntu 24.04 and newer

```sh
sudo apt install rustup just build-essential curl
rustup default stable
```

### Fedora

```sh
sudo dnf install rustup just gcc curl
rustup-init -y && . "$HOME/.cargo/env"
```

### Arch Linux

```sh
sudo pacman -S rustup just base-devel curl
rustup default stable
```

### Then, on any of them

```sh
rustup component add rust-src
cargo install cargo-binstall
cargo binstall bpf-linker      # prebuilt, LLVM matches current stable
just build                     # the probe, then zsentinel with watch
just install                   # ~/.local/bin and ~/.local/share/zsentinel
```

### Zainium OS

```sh
elevate zex install rust-src
just setup-zainium             # checks rust-src, builds bpf-linker for LLVM 22
just build
just install
```

On Zainium `just build` links zsentinel dynamically, because a static
binary can't start programs like Claude Code there.

## Writing a policy

```toml
name = "my-agent"
system = true                 # this OS's programs and libraries, read-only
workspace = "."               # the folder you start it in, read-write
keep_home = true              # keep the real HOME; TMPDIR is private
agent_dirs = ["~/.my-agent"]  # its own folders, read-write, made if missing
read_only_paths = ["/proc", "/dev/urandom"]
read_write_paths = ["/dev/null", "/dev/tty"]

[network]
tcp_connect = [443, 53]       # HTTPS, DNS over TCP
udp_connect = [53]            # DNS
```

Ports are not hosts: 443 reaches any HTTPS server. With any UDP port open,
UDP 65535 opens too, because musl's DNS lookup checks it first.

`learn` writes a policy like this for you. It runs the program inside the
policy you start from, grants folders instead of files, never grants
~/.ssh, cloud keys, .npmrc, keyrings or HOME itself, and lists what it left
out at the end of the file. Read it before you use it.

## Security

Found a way out of the sandbox? Please use a private security advisory on
GitHub, not a public issue.

## License

The userland crates are Apache-2.0 or MIT, at your option. The eBPF program
is GPL-2.0-only OR MIT ("Dual MIT/GPL"), because the kernel only lets GPL
programs use the helpers it needs.

Copyright (c) 2026 Zainium Dynamics.
