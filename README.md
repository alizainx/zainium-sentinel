# zsentinel

zsentinel runs a program with only the folders and ports you give it. I use
it for AI coding agents, build scripts and anything else I'd rather not
trust with my home directory. The kernel enforces the rules (Landlock and
seccomp), so there's no container or daemon, the sandbox needs no root, and
it's a single Rust binary.

```console
$ zsentinel run -p policies/ai-agent.toml -C ~/agent-workspace \
    -- sh -c 'echo hi > note.txt && cat note.txt; echo hi > /tmp/x'
zsentinel: policy "zainium-ai-agent" enforced (Landlock ABI 11)
zsentinel: workspace /home/you/agent-workspace
hi
sh: line 1: /tmp/x: Permission denied
```

The program could write in its workspace, but not to /tmp, which any user
can normally write to.

## Commands

**run** starts a program under a policy, which is a TOML file.
`zsentinel run claude` uses the installed policy named after the program;
`-p` picks another one by name or path, and `-C` the folder it may change.
The program and everything it starts can read only `read_only_paths`, write
only `read_write_paths` and its workspace, and use only the TCP and UDP
ports the policy lists. Where the kernel supports it, unix sockets outside
the sandbox are blocked too (so no D-Bus, and no `systemd-run --user`
escape), along with abstract sockets and signals to outside processes. A
seccomp filter handles what Landlock can't see: MPTCP, raw and ICMP
sockets, io_uring, and TIOCSTI. The environment is cut down to a short
allowlist, so API keys and tokens in your shell don't get through.

**check** runs a set of known escapes inside a sandbox on your machine
and tells you which ones the kernel blocked.

**watch** runs a program like run does and logs every file it opens, every
program it executes and every socket it connects or binds, with full
paths, as the kernel saw them. It uses eBPF and needs root to load the
probe. The program itself still runs as you.

**learn** does what watch does and then writes a policy from the log: the
policy you started from, plus the folders and ports the program used.

**init** writes a starter policy for the machine it runs on, and **list**
shows the installed policies.

The old names `guard`, `verify` and `init-policy` still work.

On Zainium OS the policies use the real system paths under /overlayer
(there's no /usr), and each agent gets a workspace under /overlayer/agents.
On Debian, Ubuntu, Fedora and Arch they use the usual /usr, /lib and /etc.

## Install

The [releases page](https://github.com/alizainx/zainium-sentinel/releases)
has a static x86_64 binary with watch included. 0.1.0 is older than the
commands above: it has `guard -p FILE --`, `verify` and `watch`, but no
`run`, `learn`, `list`, agent policies or name lookup. Build from source
for those until the next release.

```sh
curl -LO https://github.com/alizainx/zainium-sentinel/releases/download/v0.1.0/zsentinel-0.1.0-x86_64-linux.tar.gz
curl -LO https://github.com/alizainx/zainium-sentinel/releases/download/v0.1.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf zsentinel-0.1.0-x86_64-linux.tar.gz
./zsentinel-0.1.0-x86_64-linux/zsentinel verify
```

Or build it yourself, see [Building](#building). `just install` then puts
zsentinel in ~/.local/bin and the policies in
~/.local/share/zsentinel/policies, for your user only, on any distro.
`zsentinel list` shows where it looks for policies by name:

1. ~/.config/zsentinel/policies, for your own
2. ~/.local/share/zsentinel/policies, where `just install` puts them
3. on Zainium OS, /overlayer/syshub/etc/zsentinel/policies, which come with
   the system

`just install /some/dir` puts everything in /some/dir/bin and
/some/dir/share/zsentinel instead; then pass policies by path. `just
release` builds everything and packs `dist/` with the same three files as
a GitHub release: the binary with the policies, the source, and
SHA256SUMS.

~/.local/bin is on PATH by default on Debian, Ubuntu and Fedora; on Arch
add it yourself. sudo and elevate don't search it, so for watch and learn
give full paths, to zsentinel and to the program:
`elevate ~/.local/bin/zsentinel watch -p claude -- "$(command -v claude)"`.

## Requirements

Linux 6.7 or newer. zsentinel won't run on anything older. Newer kernels close
more holes:

| Kernel | Landlock ABI | What it adds |
|---|---|---|
| 6.7 | 4 | files and TCP ports |
| 6.12 | 6 | signals and abstract unix sockets stay inside the sandbox |
| 7.1 | 9 | unix sockets outside the sandbox are blocked, including the D-Bus session bus that `systemd-run --user` goes through |
| 7.2 | 10 | UDP is limited to the ports in the policy |

An agent (a policy with a workspace) needs 7.1. On an older kernel zsentinel
lists what stays open and won't start the agent unless you pass
`--allow-weaker`.

zsentinel builds the sandbox for exactly the Landlock ABI the kernel reports.
If some part of a policy can't be enforced, it stops rather than run with
less. Zainium's own kernel has everything turned on.

watch also needs BTF (`CONFIG_DEBUG_INFO_BTF=y`, so /sys/kernel/btf/vmlinux
exists) and cgroup v2. Every 6.7+ kernel from Debian, Ubuntu, Fedora and
Arch has both. It attaches with fentry, so `bpf` doesn't have to be in the
LSM list. eBPF only watches; blocking is Landlock's job.

run and check need no privileges. watch needs root to load the probe,
since distros turn off unprivileged BPF.

## Building

Everything but watch and live learning builds with plain cargo (stable
Rust 1.85 or newer):

```sh
cargo build --release
```

watch also needs the eBPF probe, which is compiled for the BPF target and
embedded in the binary. For that you need `just`, `rust-src` and a
`bpf-linker` built against the same LLVM major version as your rustc
(compare `rustc -vV` with `bpf-linker --version`). No nightly: the probe
builds on stable with `RUSTC_BOOTSTRAP=1`.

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

Ubuntu's own rustc (1.75) is too old, which is why the steps above use
rustup.

```sh
rustup component add rust-src
cargo install cargo-binstall
cargo binstall bpf-linker      # prebuilt, LLVM matches current stable
just build                     # the probe, then zsentinel with watch
just install                   # ~/.local/bin and ~/.local/share/zsentinel
```

### Zainium OS

rust-src comes from zex. The system rustc uses LLVM 22, so bpf-linker is
built for that instead of the prebuilt one:

```sh
elevate zex install rust-src
just setup-zainium             # checks rust-src, builds bpf-linker for LLVM 22
just build
just install
```

On Zainium `just build` links zsentinel against the system's musl loader
instead of statically. A static zsentinel doesn't load libsys_resolver.so,
so it can't start programs whose ELF interpreter is an FHS path like
/lib/ld-musl-x86_64.so.1, Claude Code among them. The static release binary
has the same problem there, so on Zainium build it with `just`.

Either way the binary is built in `target/release/zsentinel` before
`just install` copies it. `just uninstall` removes it again.

## Quick start

### 1. Make a policy

```sh
zsentinel init --agent -o agent-policy.toml
```

init writes paths that fit the machine: the system under /overlayer
on Zainium OS, and /usr, /lib, /bin and /etc elsewhere. Without `--agent`
you get a general starter policy instead. The agent policy on Zainium:

```toml
name = "ai-agent"
workspace = "/overlayer/agents/workspace"
read_only_paths = [
    "/overlayer/syshub",
    "/overlayer/zexlib/union",
    "/proc",
    "/dev/urandom",
]
read_write_paths = [
    "/dev/null",
    "/dev/tty",
]
```

The workspace is the only folder the agent can write to. zsentinel creates
it with mode 0700 and a private `tmp/` inside, and points HOME, TMPDIR and
the XDG folders there. An agent never gets /tmp or /dev/shm.

### 2. Run something in it

```sh
zsentinel run -p agent-policy.toml -- ./my-agent-script.sh
```

If the script, or anything it starts, tries to write outside its workspace
and `read_write_paths`, the kernel refuses with EACCES. Give each agent its
own folder with `-C`.

On Zainium OS /overlayer/agents belongs to root, so create the workspace
once and hand it to the agent's user:

```sh
elevate mkdir -p /overlayer/agents/<id>/workspace
elevate chown <user> /overlayer/agents/<id>/workspace
zsentinel run -p ai-agent -C /overlayer/agents/<id>/workspace \
  -- ./my-agent-script.sh
```

Until you do, zsentinel stops with an error. On other distros the default
workspace is ~/agent-workspace and needs no setup.

### 3. Run a coding agent with its own login

Agents like Claude Code keep their login and settings in HOME. The policies
for them keep the real HOME, so nothing has to be copied or logged into
again:

```sh
cd ~/my-project
zsentinel run claude
```

The agent may change the folder you start it in, its own files (for Claude
~/.claude and ~/.claude.json) and a private tmp in ~/.cache/zsentinel/tmp.
The rest of your home, /tmp, the session bus and the other agents' files
stay closed. zsentinel refuses to start from your home folder itself, since
that would open all of it. The same file works on Zainium OS and on other
distros.

Four settings make this work:

```toml
system = true            # this OS's programs and libraries, read-only
workspace = "."          # the folder zsentinel is started in
keep_home = true         # HOME stays real; TMPDIR is a private folder
agent_dirs = ["~/.claude"]   # read-write, created 0700 if missing
```

A file such as ~/.claude.json has to exist already, because the agent can't
create files in HOME. Claude makes it on its first run outside the sandbox.

Policies like this ship for these agents, each with only its own folders:

| `-p` | Agent | Its folders |
|---|---|---|
| `claude` | Claude Code | ~/.claude, ~/.claude.json |
| `codex` | OpenAI Codex CLI | ~/.codex |
| `gemini` | Gemini CLI | ~/.gemini, ~/.agents |
| `opencode` | opencode | its four XDG folders, ~/.opencode/bin |
| `aider` | aider | ~/.aider, reads ~/.aider.conf.yml and ~/.env |
| `cursor-agent` | Cursor CLI | ~/.cursor, ~/.config/cursor |
| `goose` | goose | its three XDG folders, ~/.agents |
| `copilot` | GitHub Copilot CLI | ~/.copilot, ~/.cache/copilot |
| `qwen` | Qwen Code | ~/.qwen |

So Claude can't read Codex's login, Codex can't read Claude's, and so on.
Gemini and goose share ~/.agents, a common skills folder. Only the Claude
policy has been run with the real agent so far; the others are written
from each agent's docs and source, and CI checks that each one can write
its own folders and nothing of the others'. Log in once outside the
sandbox: most logins listen on a localhost port the policies don't open.

### 4. Network

Every port is closed unless the policy opens it:

```toml
[network]
tcp_connect = [443, 53]    # HTTPS, and DNS over TCP
udp_connect = [53]         # DNS
```

These are ports, not hosts, so 443 reaches any HTTPS server.

When a policy opens any UDP port, zsentinel also opens UDP 65535. musl's
`getaddrinfo()` connects to 127.0.0.1:65535 to see whether IPv4 and IPv6
work, and without that port every lookup that uses `AI_ADDRCONFIG` fails.
Landlock can't limit the port to loopback, so like 53 it's open to any
host.

### 5. Check your machine

```sh
zsentinel check
```

It tries each known escape inside an agent sandbox (leaking an API key,
writing outside the workspace, reaching the D-Bus session bus, signalling
an outside process, TCP and UDP to closed ports, MPTCP, io_uring, TIOCSTI
and a few more) and prints which ones were blocked.

### 6. See what a program does

```sh
elevate ~/.local/bin/zsentinel watch -p ai-agent -C ~/agent-ws -o events.txt \
  -- sh -c 'echo hi > note.txt; cat note.txt; python3 -c "import socket; socket.create_connection((\"1.1.1.1\", 443), 3)"'
```

sudo works too. The program runs in its sandbox, as you, and events.txt is
yours. Here it is from Zainium, minus the reads:

```
35902 sh              write /home/you/agent-ws/note.txt
35903 sh              exec  /overlayer/syshub/bin/cat
35903 sh              exec  /overlayer/syshub/x86_64-zainium-linux-musl/lib/libc.so
35902 sh              exec  /overlayer/syshub/bin/python3.14
35902 python3         connect tcp 1.1.1.1:443
```

Each exec is followed by one for the ELF loader (musl's libc.so here).
Without `-o` the events go to stderr. OverlayFS opens files on its own
internal mounts too; those are the kernel's, not the program's, so watch
leaves them out.

### 7. Learn a policy

```sh
cd ~/my-project
elevate ~/.local/bin/zsentinel learn -p claude -o claude-learned.toml -- "$(command -v claude)"
zsentinel run -p ./claude-learned.toml claude
```

learn runs the program the way watch does, inside the policy you give it,
not unconfined: an agent fed a poisoned repo would do its damage exactly
while you're learning. The open hook fires before Landlock decides, so
opening an existing file the policy doesn't allow still shows up in the log,
and the new policy can allow it. Creating a new file in a folder the policy
doesn't grant is refused earlier and doesn't show up. If the program stops
early because something was refused, run learn again with the learned
policy as `-p`, or start from a looser one.

What ends up in the file:

- a folder per thing used, not a file: the program's folder under HOME
  (~/.npm, ~/.config/goose), the containing folder elsewhere. Agents often
  write by temp file and rename, which a rule for one file doesn't survive.
- folders the program wrote under HOME go in `agent_dirs`, so a later run
  can create them.
- every learned line says how many events led to it and gives an example.
- ~/.ssh, ~/.gnupg, ~/.aws, ~/.kube, ~/.docker, ~/.netrc, ~/.npmrc, keyrings,
  .env files outside the project and HOME itself are never granted. They are
  listed at the end of the file with the unix sockets, which aren't granted
  either.
- if events were lost while watching, the file says so at the top.

The events are kept next to the policy in `claude-learned.toml.events`.
`zsentinel learn -p claude --from events.txt -o new.toml` builds a policy
from a log you already have, without root. It's one run's worth of
behaviour, so read it before you use it.

## Layout

| Folder | Crate | What's in it |
|---|---|---|
| `sentinel-core/` | zsentinel-core | policy format, Landlock, seccomp, env allowlist, learning |
| `zsentinel-cli/` | zsentinel | the `zsentinel` command |
| `sentinel-ebpf/` | (not published) | the eBPF probe, built with aya |
| `sentinel-common/` | zsentinel-common | the event type the probe and the CLI share |

## Security

Found a way out of the sandbox? Please report it through a private security
advisory on GitHub, not a public issue.

## License

The userland crates are licensed under either of [Apache-2.0](LICENSE-APACHE)
or [MIT](LICENSE-MIT), at your option. Unless you say otherwise, anything
you contribute is dual licensed the same way.

The eBPF program declares the license string "Dual MIT/GPL", because the
kernel only lets GPL-compatible programs use the GPL-only helpers it needs.
Its source is GPL-2.0-only OR MIT.

Copyright (c) 2026 Zainium Dynamics.
