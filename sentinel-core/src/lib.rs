// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! sentinel-core: the policy format and the Landlock sandbox.

pub mod policy;

pub use policy::{Policy, is_zainium, starter_policy};
