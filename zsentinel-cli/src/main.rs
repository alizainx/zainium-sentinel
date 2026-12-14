// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! zsentinel: the command-line tool.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sentinel_core::{Enforcement, Policy};

/// Run a program inside a Landlock sandbox and watch it with eBPF.
#[derive(Parser)]
#[command(name = "zsentinel", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a starter policy file you can edit.
    InitPolicy {
        /// Where to write it.
        #[arg(short, long, default_value = "policy.toml")]
        output: PathBuf,
        /// Overwrite the file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Run a program confined to the paths in a policy.
    Guard {
        /// The policy file.
        #[arg(short, long)]
        policy: PathBuf,
        /// The program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::InitPolicy { output, force } => init_policy(output, force),
        Cmd::Guard { policy, command } => guard(policy, command),
    }
}

fn init_policy(output: PathBuf, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            output.display()
        );
    }
    std::fs::write(&output, sentinel_core::starter_policy())
        .with_context(|| format!("cannot write {}", output.display()))?;
    let flavour = if sentinel_core::is_zainium() {
        "Zainium OS"
    } else {
        "Linux"
    };
    eprintln!(
        "zsentinel: wrote a {flavour} starter policy to {}",
        output.display()
    );
    Ok(())
}

fn guard(policy_path: PathBuf, command: Vec<OsString>) -> Result<()> {
    let policy = Policy::load(&policy_path)?;
    let paths = sentinel_core::resolve_paths(&policy);

    for p in &paths.missing {
        eprintln!(
            "zsentinel: note: {} does not exist here, skipped",
            p.display()
        );
    }

    match sentinel_core::apply(&paths)? {
        Enforcement::Full => eprintln!("zsentinel: policy \"{}\" enforced", policy.name),
        Enforcement::Partial => eprintln!(
            "zsentinel: warning: policy \"{}\" only partly enforced (old Landlock)",
            policy.name
        ),
    }

    // From here on this process is sandboxed. exec() replaces it with the
    // program, which keeps the sandbox. exec() only returns if it failed.
    let err = Command::new(&command[0]).args(&command[1..]).exec();
    Err(err).with_context(|| format!("could not start {:?}", command[0]))
}
