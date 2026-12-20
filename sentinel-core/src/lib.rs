// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! sentinel-core: the policy format and the Landlock sandbox.

pub mod btf;
pub mod env;
pub mod learn;
pub mod policy;
pub mod sandbox;
pub mod seccomp;
pub mod workspace;

pub use policy::{
    Policy, agent_policy, find_installed_policy, find_policy, is_zainium, policy_dirs,
    starter_policy,
};
pub use sandbox::{Coverage, MIN_ABI, ResolvedPaths, apply, kernel_abi, resolve_paths};
pub use workspace::{Workspace, create_agent_dirs, default_workspace};
