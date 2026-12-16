# Zainium Sentinel (zsentinel)

Working notes on what this is and where it's headed. The README is the short
version; this is the longer one, kept so the plan doesn't drift.

## The idea

zsentinel runs a program and keeps it in a box. Up front it decides which folders
the program can read and write, using Landlock. While it runs, it watches from
the kernel what the program actually does (the programs it starts, the files it
opens, the sockets it opens) using eBPF through the aya crate. Confining with
Landlock needs no root. The eBPF watching needs root or CAP_BPF on most distros,
since they turn off unprivileged BPF; on Zainium that goes through elevate. No
daemon, no C, one static binary.

Two halves. Landlock stops the program reaching anything outside its box. The
eBPF side records what it did, so you can look afterwards or block things while
they happen.

It should be useful on any Linux machine, and do more on Zainium OS, where it can
tie into fs-verity, elevate and the /overlayer/agents layer.

## What it should do

1. Generate a policy by watching it.

   Writing Landlock or AppArmor rules by hand is tedious and easy to get wrong.
   So run the program once under zsentinel, let it log every file, socket and
   capability it touched, and print a tight Landlock + eBPF profile from that. In
   the TUI that's the [G]enerate Sandbox button. This is the part that gets people
   to actually use the kernel's security features instead of leaving them off.

2. Guard and audit untrusted runs.

   Build scripts, zex package recipes and AI coding agents all run code you did
   not write. Point zsentinel at them and it watches at the kernel level. If a
   dependency's build script suddenly reads an ssh key, or an agent opens a
   connection to an address it has no reason to touch, the eBPF/LSM hook can block
   it and write it to a signed audit log: a record of what ran and what it
   touched, close to an SBOM / provenance trail. On Zainium this sits in front of
   /overlayer/agents.

3. Turn a kernel failure into a repro.

   For our own kernel (linux-zainium) and for upstream work. If a syscall sequence
   trips a WARN/BUG or a Landlock regression, capture that sequence and its eBPF
   trace and pack it into a small standalone Rust test someone can run, the sort of
   thing you can send to LKML. This one is later and experimental, but it is where
   the kernel-dev crowd actually is.

## How it ships

* A normal Rust CLI you `cargo install`. Runs on Ubuntu, Fedora, Arch and Zainium.
* Deeper hooks on Zainium (fs-verity, elevate) but never required. It stays
  standalone, not welded to zex or /overlayer.
* Pure Rust via aya. No libbpf, no Clang/LLVM at runtime. Builds static against
  musl into one binary.
* Optional terminal UI (ratatui): watch live which process is using which file,
  capability or port, and lock it down from there.

## Where it runs

Linux 6.7 or newer (5.x is end of life). It does not assume the kernel has everything, it checks (that
is `doctor`) and uses what is there.

* Landlock on and active: the file sandbox works. If it is missing, `guard`
  refuses rather than run something unconfined and call it safe.
* BPF and BTF present (Ubuntu and Fedora both ship them): the eBPF watching
  works, with root or CAP_BPF.
* BPF LSM in the active lsm list: block-on-violation works. Fedora usually has
  it; on Ubuntu you add `lsm=...,bpf` to the kernel command line and reboot.
  Without it the tool still watches, it just cannot block from the LSM (seccomp
  can still deny syscalls).

Zainium's kernel already has all of this on, so everything works out of the box.

## Crates

Current workspace:

* sentinel-common: types shared between the kernel probe and userland.
* sentinel-ebpf: the aya probes (execve, open, connect, ...) feeding a RingBuf.
* sentinel-core: Landlock rules, the policy format, the profile builder.
* zsentinel-cli: the `zsentinel` command (init-policy, guard, later watch /
  doctor / audit).

sentinel-core has the policy format, the Landlock sandbox and the agent workspace;
zsentinel-cli has init-policy and guard.

## Policy

TOML, read by sentinel-core:

```toml
name = "zainium-ai-agent"
workspace        = "/overlayer/agents/workspace"   # the only writable root
read_only_paths  = ["/overlayer/syshub", "/overlayer/zexlib/union"]
read_write_paths = ["/dev/null", "/dev/tty"]       # no /tmp — see "Agent write-jail" below
```

Starter policies live in policies/.

## Agent write-jail: workspace only, no /tmp

Decision for the AI-agent policies: give the guarded agent exactly one writable
root, its own workspace, and nothing else. Drop /tmp from read_write_paths, and
drop /dev/shm with it. Both are shared, world-writable tmpfs: the classic place to
stage a payload that outlives the run, collude with another process, or get hit by
a symlink/TOCTOU race on a predictable path. In their place the guard points TMPDIR
(and HOME, and the XDG dirs) inside the workspace, so well-behaved tools keep
working while the shared surface is gone.

The env redirect is convenience, not the control. Even if a tool hardcodes /tmp
the write fails: /tmp was never granted, and Landlock denies what it did not grant.
Security does not depend on the environment being honored.

On Zainium the workspace is /overlayer/agents/<id>/workspace; on a standard distro
it is a home folder (~/agent-workspace). The read-only base differs by system
(/overlayer/syshub + /overlayer/zexlib/union, vs /usr, /lib, /lib64, /bin, /etc),
the write-jail model is the same. Per-agent workspaces so one agent cannot touch
another's.

Full design — the guard's setup order, both policy files and the acceptance tests
— is in zainium-sentinel-guide/phase-1/new_guide.md.

## What it does and does not cover

Trust the kernel's Landlock and eBPF, and zsentinel's own code. Treat the guarded
program as hostile. It protects the filesystem outside the policy and gives a
record of what ran. It will not save you from a kernel bug, a hardware side
channel, or a program eating all your RAM (use cgroups for that), and anything
that genuinely needs root to contain is out of scope. If the kernel cannot enforce
what the policy asks for, it should say so and refuse, not run unconfined.

## Rough order

1. Landlock confinement + `guard` + `init-policy`, with the agent write-jail (done).
   1.5. Hardening (done): build for the kernel's exact Landlock ABI, network
   ports, signal and abstract-socket scopes, unix-socket connect (7.1+), a
   seccomp filter for what Landlock misses, a clean environment, no inherited
   fds, and `zsentinel verify`. Agents refuse to start on kernels that leave
   known escapes open, unless `--allow-weaker`.
2. eBPF probes (execve, open, connect) over a RingBuf, event types in
   sentinel-common (done: `zsentinel watch`, fentry on the security_* hooks,
   filtered by a per-run cgroup).
3. The watch-and-generate flow, plus a signed audit log.
4. `doctor` (what can this kernel enforce) and `audit` (read a log back).
5. The ratatui TUI with the [G]enerate button.
6. Block-on-violation via an eBPF/LSM hook, and the guardrail for recipes and
   agents.
7. The LKML repro mode (experimental).
8. musl static release, packaging (zex and crates.io), first tag.

## Licensing

Userland is Apache-2.0 OR MIT. sentinel-ebpf stays GPL-2.0-only OR MIT, and its
in-kernel license string is "Dual MIT/GPL" so the verifier lets it use the
GPL-only BPF helpers.

## Status

Early. Step 1 works: `guard` confines a program with Landlock, on Zainium and
on FHS distros, and agent policies get a private workspace with no shared /tmp.
Step 1.5 closed the escapes found on kernel 7.3 (env leak, D-Bus and
`systemd-run --user`, signals, TCP/UDP); `zsentinel verify` re-checks them on
any machine. Step 2 works: `zsentinel watch` prints every file, exec and
socket of a guarded program from the kernel. Generating a policy from that
(step 3) is next. The rest is the plan, not done yet.
