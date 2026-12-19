// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! Turn a Policy into a Landlock ruleset and lock the current process into it.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
};

use crate::policy::{Network, Policy, system_paths};
use crate::workspace::expand_home;

/// Landlock ABI 4 (Linux 6.7) is the floor: the first ABI that confines both
/// files and TCP. Below it zsentinel refuses to run.
pub const MIN_ABI: i32 = 4;

/// `LANDLOCK_CREATE_RULESET_VERSION` from <linux/landlock.h>.
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

/// The Landlock ABI version of the running kernel, or 0 if Landlock is off.
pub fn kernel_abi() -> i32 {
    // SAFETY: with a null attr, size 0 and the VERSION flag, the kernel only
    // returns a number; nothing is read or written through the pointer.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if v < 0 { 0 } else { v as i32 }
}

/// What this kernel's Landlock can enforce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    pub abi: i32,
}

impl Coverage {
    pub fn detect() -> Self {
        Self { abi: kernel_abi() }
    }

    /// Signals and abstract unix sockets stay inside the sandbox (ABI 6, Linux 6.12).
    pub fn scopes(&self) -> bool {
        self.abi >= 6
    }

    /// connect() to unix sockets outside the sandbox is denied (ABI 9, Linux 7.1).
    pub fn resolve_unix(&self) -> bool {
        self.abi >= 9
    }

    /// UDP can be limited to given ports (ABI 10, Linux 7.2).
    pub fn udp_ports(&self) -> bool {
        self.abi >= 10
    }

    /// What stays open for this network policy on this kernel.
    pub fn gaps(&self, net: &Network) -> Vec<&'static str> {
        let mut gaps = Vec::new();
        if !self.scopes() {
            gaps.push(
                "signals to processes outside the sandbox and abstract unix sockets \
                 are not blocked (needs Linux 6.12)",
            );
        }
        if !self.resolve_unix() {
            gaps.push(
                "unix sockets outside the sandbox can be reached, including the D-Bus \
                 session bus, through which `systemd-run --user` escapes (needs Linux 7.1)",
            );
        }
        if !self.udp_ports() && !net.udp_connect.is_empty() {
            gaps.push(
                "UDP cannot be limited to the listed ports, so every UDP port is \
                 reachable (needs Linux 7.2)",
            );
        }
        gaps
    }
}

/// The policy's paths after resolving them against the real filesystem.
#[derive(Debug, Default)]
pub struct ResolvedPaths {
    pub read_only: Vec<PathBuf>,
    pub read_write: Vec<PathBuf>,
    /// Paths in the policy that do not exist here. They get no rule.
    pub missing: Vec<PathBuf>,
    /// Paths that only seem to exist because libsys_resolver (Zainium OS)
    /// remaps them, such as /usr or /lib. They get no rule.
    pub not_real: Vec<PathBuf>,
}

/// Turn every policy path into an absolute path with symlinks followed.
///
/// On Zainium OS, libsys_resolver is preloaded into this process too: a
/// missing /usr/... is answered from /overlayer/syshub/..., so
/// `canonicalize` alone would accept it. Landlock works on real inodes and
/// knows nothing of that remap, so an absolute path is trusted only if its
/// first component really is in `/`. Listing `/` is not remapped.
/// A leading `~` means $HOME; without HOME the path is left as it is and
/// ends up in `missing`.
pub fn resolve_paths(policy: &Policy) -> ResolvedPaths {
    let root = real_root_entries();
    let mut out = ResolvedPaths {
        read_only: policy.system.then(system_paths).unwrap_or_default(),
        ..Default::default()
    };
    for (paths, rw) in [
        (&policy.read_only_paths, false),
        (&policy.read_write_paths, true),
        (&policy.agent_dirs, true),
    ] {
        for p in paths {
            let p = expand_home(p).unwrap_or_else(|_| p.clone());
            if !is_under_real_root(&p, &root) {
                out.not_real.push(p);
                continue;
            }
            match std::fs::canonicalize(&p) {
                Ok(abs) if rw => out.read_write.push(abs),
                Ok(abs) => out.read_only.push(abs),
                Err(_) => out.missing.push(p),
            }
        }
    }
    out
}

/// The names that really are in `/`.
fn real_root_entries() -> Vec<OsString> {
    std::fs::read_dir("/")
        .map(|dir| dir.filter_map(|e| e.ok().map(|e| e.file_name())).collect())
        .unwrap_or_default()
}

/// True for relative paths and for absolute paths whose first component is
/// one of `root`. `/` itself counts as real.
fn is_under_real_root(path: &Path, root: &[OsString]) -> bool {
    if !path.is_absolute() {
        return true;
    }
    match path.components().nth(1) {
        Some(Component::Normal(first)) => root.iter().any(|r| r == first),
        _ => true,
    }
}

/// Lock the current process, and every process it starts later, into the
/// paths and ports. This cannot be undone.
///
/// The ruleset is built for exactly the ABI the kernel reports, as a hard
/// requirement: if any part cannot be enforced this fails rather than run
/// with less.
pub fn apply(paths: &ResolvedPaths, net: &Network, cov: Coverage) -> Result<()> {
    if cov.abi < MIN_ABI {
        bail!(
            "zsentinel needs Linux 6.7 or newer (Landlock ABI {MIN_ABI}); this kernel \
             reports ABI {}, so the program was NOT started",
            cov.abi
        );
    }
    let abi = ABI::from(cov.abi);

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        // Every filesystem and network right this ABI knows is denied unless
        // a rule allows it. From ABI 9 that includes connecting to unix sockets.
        .handle_access(AccessFs::from_all(abi))
        .context("Landlock rejected the filesystem rights")?
        .handle_access(AccessNet::from_all(abi))
        .context("Landlock rejected the network rights")?;
    if cov.scopes() {
        // No exceptions are possible for scopes: signals and abstract unix
        // sockets only reach processes inside this sandbox.
        ruleset = ruleset
            .scope(Scope::from_all(abi))
            .context("Landlock rejected the scopes")?;
    }

    let mut created = ruleset
        .create()
        .context("could not create the Landlock ruleset")?
        // read_only: read files, list folders, execute.
        .add_rules(path_beneath_rules(
            &paths.read_only,
            AccessFs::from_read(abi),
        ))
        .context("could not add a read-only rule")?
        // read_write: everything, read and write.
        .add_rules(path_beneath_rules(
            &paths.read_write,
            AccessFs::from_all(abi),
        ))
        .context("could not add a read-write rule")?;

    for &port in &net.tcp_connect {
        created = created
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .with_context(|| format!("could not allow TCP connect to port {port}"))?;
    }
    for &port in &net.tcp_bind {
        created = created
            .add_rule(NetPort::new(port, AccessNet::BindTcp))
            .with_context(|| format!("could not allow TCP bind on port {port}"))?;
    }
    if cov.udp_ports() && !net.udp_connect.is_empty() {
        for &port in &net.udp_connect {
            created = created
                .add_rule(NetPort::new(port, AccessNet::ConnectSendUdp))
                .with_context(|| format!("could not allow UDP to port {port}"))?;
        }
        // The first send from an unbound socket binds an ephemeral port,
        // which needs BindUdp on port 0.
        created = created
            .add_rule(NetPort::new(0, AccessNet::BindUdp))
            .context("could not allow the UDP auto-bind")?;
        // With AI_ADDRCONFIG, musl's getaddrinfo() connects a UDP socket to
        // 127.0.0.1:65535 and [::1]:65535 to see which families work, and
        // fails the whole lookup on EACCES. Landlock can't limit this to
        // loopback, so 65535 is open to every host, like the DNS port.
        if !net.udp_connect.contains(&65535) {
            created = created
                .add_rule(NetPort::new(65535, AccessNet::ConnectSendUdp))
                .context("could not allow the resolver's address check")?;
        }
    }

    let status = created
        .restrict_self()
        .context("could not enforce the Landlock ruleset")?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        bail!(
            "Landlock enforced only part of the ruleset ({:?}), so the program was NOT started",
            status.ruleset
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_top_level_names_are_trusted() {
        let root: Vec<OsString> = ["overlayer", "tmp", "proc"].map(OsString::from).to_vec();
        assert!(is_under_real_root(Path::new("/overlayer/syshub"), &root));
        assert!(is_under_real_root(Path::new("/tmp"), &root));
        assert!(is_under_real_root(Path::new("./"), &root));
        assert!(is_under_real_root(Path::new("/"), &root));
        assert!(!is_under_real_root(Path::new("/usr"), &root));
        assert!(!is_under_real_root(Path::new("/lib64/ld.so"), &root));
    }

    #[test]
    fn gaps_follow_the_kernel_tiers() {
        let none = Network::default();
        let dns = Network {
            udp_connect: vec![53],
            ..Network::default()
        };
        assert_eq!(Coverage { abi: 4 }.gaps(&none).len(), 2); // scopes, unix sockets
        assert_eq!(Coverage { abi: 6 }.gaps(&none).len(), 1); // unix sockets
        assert!(Coverage { abi: 9 }.gaps(&none).is_empty());
        assert_eq!(Coverage { abi: 9 }.gaps(&dns).len(), 1); // UDP ports
        assert!(Coverage { abi: 10 }.gaps(&dns).is_empty());
    }
}
