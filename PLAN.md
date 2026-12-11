# Zainium Sentinel (zsentinel) — plan

The complete plan for zsentinel: what it is, how it is built, and in what order.
The README is the short version; this document is the source of truth for scope.

It is written to match the project as it actually stands — a pure-Rust tool built
on **Linux Landlock** (enforcement) and **eBPF via aya** (observation) — and the
earlier research positioning: confine and audit untrusted code, build steps and
AI coding agents, with a drop-in path into existing runners.

## 1. What it is

zsentinel is a small, unprivileged **sandbox and audit layer** for Linux. Given a
command and a policy it:

1. **confines** the process before it starts — which folders it may read or
   write — using **Landlock** (needs no root);
2. **execs** the command inside that confinement;
3. **observes** what the process actually does — the programs it starts, the
   files it opens, the network it reaches — from the kernel using a pure-Rust
   **eBPF** probe (aya), and records it as an audit trail.

Enforcement answers *"it cannot touch anything outside its allowed folders"*.
Observation answers *"show me exactly what it did"*. Together they make it safe
to run code you do not fully trust — and to prove, afterwards, what it touched.

## 2. The problem

You constantly run code you did not write and cannot fully trust: build scripts,
third-party dependencies (the supply chain), downloaded tools, and increasingly
**AI coding agents** that run commands on your behalf. The usual answers are
heavy (containers, VMs), need root, or are all-or-nothing — and none of them give
you a clean record of what the process actually did.

zsentinel fills that gap with a single, unprivileged command-line tool.

## 3. Goals and non-goals

**Goals**

- Works **unprivileged** — no root, no setuid, no daemon.
- **Pure Rust**, no C libraries, no libbpf or runtime Clang (aya compiles the
  eBPF probe from Rust).
- **Small and auditable** — the kind of security tool a reviewer can read and
  trust; written by hand, `unsafe` kept to the kernel shims and justified.
- **Static / musl ready** — one portable binary.
- **Explicit policy** — a short, declarative TOML profile; no implicit magic.
- **Audit trail** — a structured record of what ran.
- Native to **Zainium OS** (protect `/overlayer/syshub`, lock down
  `/overlayer/agents`) and to standard Linux (Arch, Fedora, Ubuntu, Debian).

**Non-goals**

- Not a container runtime, image format, or orchestrator.
- Not a VM or hypervisor.
- Not a replacement for system-wide MAC policy (SELinux/AppArmor).
- Not a resource limiter — use cgroups for CPU/memory/PIDs.
- Not a defense against kernel 0-days or hardware side channels.

## 4. Architecture

A Cargo workspace of four crates:

```
zainium-sentinel/
  sentinel-common/   shared data types passed between the kernel probe and userland
  sentinel-ebpf/     aya eBPF kernel probes (target bpfel-unknown-none)
  sentinel-core/     Landlock rules, TOML policy reader, policy builder
  zsentinel-cli/     the `zsentinel` command-line tool
```

**Enforcement — Landlock (ABI V4+).** `sentinel-core` turns a policy's
`read_only_paths` / `read_write_paths` into a Landlock ruleset applied to the
process (and everything it starts) before `exec`. Anything outside the policy is
denied by the kernel with `EACCES`, even if the program is compromised. ABI V4
(kernel 6.7+) adds network rules.

**Observation — eBPF / aya.** `sentinel-ebpf` attaches small kernel probes for
`execve`, file opens and network connections and streams events to userland over
a BPF **RingBuf**, using types shared through `sentinel-common`. No libbpf, no
runtime Clang — aya builds the probe from Rust.

**CLI.** `zsentinel`:

| command | does |
|---------|------|
| `init-policy --output P.toml` | writes a starter policy |
| `guard --policy P.toml -- <cmd>` | runs `<cmd>` confined to the policy, observed |
| `doctor` *(planned)* | reports what the host kernel can enforce |
| `audit <log>` *(planned)* | summarises what a guarded run touched |

**Policy (TOML).**

```toml
name = "zainium-agent-default"
read_only_paths  = ["/overlayer/syshub", "/usr", "/lib"]
read_write_paths = ["/overlayer/agents", "/tmp"]
```

Starter policies live in [`policies/`](policies/).

## 5. Security model

- **Trusted:** the kernel's Landlock/eBPF implementation and zsentinel's own
  small, audited code.
- **Untrusted:** the guarded process — assume it is adversarial.
- **Protects:** the host filesystem outside the policy; gives a record of
  process starts, file opens and network attempts.
- **Does not protect against:** kernel vulnerabilities, hardware side channels,
  resource exhaustion (use cgroups), or anything that fundamentally needs root to
  contain.
- **Fails closed:** if the kernel cannot enforce the policy, say so and refuse
  rather than running unconfined.

## 6. Running AI coding agents

A common case, and the one that motivated the audit layer: an autonomous agent
runs shell commands on your machine. Under zsentinel the agent's process tree is
confined to a workspace (read the project and toolchain, write only the workspace
and `/tmp`), the base system and `/overlayer/agents` are protected, and every
program it starts, file it opens and connection it makes is recorded. It is meant
to drop in front of an existing runner (for example a coding agent's shell tool)
rather than replace it.

## 7. Roadmap

| Milestone | Deliverable |
|-----------|-------------|
| **M1** | Landlock filesystem confinement + `guard` + `init-policy` (done / in progress) |
| **M2** | eBPF probes (execve, open, connect) over RingBuf; event types in `sentinel-common` |
| **M3** | Audit trail: collect events into a structured log + `audit` summary |
| **M4** | `doctor` — host capability report (Landlock ABI, BPF, kernel) |
| **M5** | Network rules (Landlock ABI V4) and an opt-in no-network mode |
| **M6** | Runner adapter: drop zsentinel in front of an AI agent's shell tool |
| **M7** | Docs, musl static release, packaging (zex and crates.io), first tag |

## 8. Funding

zsentinel is a public-good security primitive. For grant programs such as
[NLnet / NGI Zero](https://nlnet.nl/), the framing is **unprivileged Linux
process and supply-chain isolation** — a general-purpose, open-source tool any
project can adopt, independent of any one vendor or use case.

## 9. Licensing

Userland crates are dual **Apache-2.0 OR MIT** (the Rust ecosystem convention).
The in-kernel eBPF program keeps a GPL-compatible license string so the verifier
allows the GPL-only BPF helpers it uses — see the README for the details.

## 10. Status

Early. `sentinel-core`, `sentinel-common`, `sentinel-ebpf` and `zsentinel-cli`
exist; Landlock confinement and the CLI are the first working pieces. The eBPF
audit path, `doctor` and `audit` are next. Code lands milestone by milestone,
written by hand.
