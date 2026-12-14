// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! Turn a Policy into a Landlock ruleset and lock the current process into it.

use std::path::PathBuf;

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
}

/// Turn every policy path into an absolute path with symlinks followed.
pub fn resolve_paths(policy: &Policy) -> ResolvedPaths {
    let mut out = ResolvedPaths::default();
    for p in &policy.read_only_paths {
        match std::fs::canonicalize(p) {
            Ok(abs) => out.read_only.push(abs),
            Err(_) => out.missing.push(p.clone()),
        }
    }
    for p in &policy.read_write_paths {
        match std::fs::canonicalize(p) {
            Ok(abs) => out.read_write.push(abs),
            Err(_) => out.missing.push(p.clone()),
        }
    }
    out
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
