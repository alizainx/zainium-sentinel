// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! Turn a Policy into a Landlock ruleset and lock the current process into it.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use landlock::{
    ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    path_beneath_rules,
};

use crate::policy::Policy;

/// The newest Landlock ABI we ask for. On an older kernel the landlock crate
/// uses what that kernel has ("best effort"); `apply` reports how it went.
const TARGET_ABI: ABI = ABI::V4;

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
/// missing /usr/... is quietly answered from /overlayer/syshub/..., so
/// `canonicalize` alone would accept it. Landlock works on real inodes and
/// knows nothing of that remap, so an absolute path is trusted only if its
/// first component really is in `/`. Listing `/` is not remapped.
pub fn resolve_paths(policy: &Policy) -> ResolvedPaths {
    let root = real_root_entries();
    let mut out = ResolvedPaths::default();
    for (paths, rw) in [
        (&policy.read_only_paths, false),
        (&policy.read_write_paths, true),
    ] {
        for p in paths {
            if !is_under_real_root(p, &root) {
                out.not_real.push(p.clone());
                continue;
            }
            match std::fs::canonicalize(p) {
                Ok(abs) if rw => out.read_write.push(abs),
                Ok(abs) => out.read_only.push(abs),
                Err(_) => out.missing.push(p.clone()),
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

/// How much of the ruleset the kernel actually enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// Every access right we asked for is enforced.
    Full,
    /// The kernel's Landlock is older than TARGET_ABI, so some rights (for
    /// example truncate, or renaming files across folders) are not controlled.
    Partial,
}

/// Lock the current process, and every process it starts later, into the
/// paths. This cannot be undone. Fails if the kernel enforces nothing.
pub fn apply(paths: &ResolvedPaths) -> Result<Enforcement> {
    let abi = TARGET_ABI;

    let status = Ruleset::default()
        // Every filesystem right this ABI knows is denied unless a rule allows it.
        .handle_access(AccessFs::from_all(abi))
        .context("Landlock does not support the requested access rights")?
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
        .context("could not add a read-write rule")?
        .restrict_self()
        .context("could not enforce the Landlock ruleset")?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok(Enforcement::Full),
        RulesetStatus::PartiallyEnforced => Ok(Enforcement::Partial),
        RulesetStatus::NotEnforced => bail!(
            "this kernel does not enforce Landlock (too old, or `landlock` missing \
             from the active LSM list), so the program was NOT started"
        ),
    }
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
}
