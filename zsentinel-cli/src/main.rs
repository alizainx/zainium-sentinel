// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! zsentinel: the command-line tool.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sentinel_core::{Enforcement, Policy, Workspace};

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
        /// Write an AI-agent policy: the agent may write only its workspace.
        #[arg(long)]
        agent: bool,
        /// The agent's workspace (implies --agent). Default:
        /// /overlayer/agents/workspace on Zainium, ~/agent-workspace elsewhere.
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Run a program confined to the paths in a policy.
    Guard {
        /// The policy file.
        #[arg(short, long)]
        policy: PathBuf,
        /// Use this workspace instead of the one in the policy (one per agent).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// The program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::InitPolicy {
            output,
            force,
            agent,
            workspace,
        } => init_policy(output, force, agent, workspace),
        Cmd::Guard {
            policy,
            workspace,
            command,
        } => guard(policy, workspace, command),
    }
}

fn init_policy(
    output: PathBuf,
    force: bool,
    agent: bool,
    workspace: Option<PathBuf>,
) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            output.display()
        );
    }
    let flavour = if sentinel_core::is_zainium() {
        "Zainium OS"
    } else {
        "Linux"
    };
    let (text, kind) = if agent || workspace.is_some() {
        let ws = workspace.unwrap_or_else(sentinel_core::default_workspace);
        (sentinel_core::agent_policy(&ws), "AI-agent")
    } else {
        (sentinel_core::starter_policy().to_string(), "starter")
    };
    std::fs::write(&output, text).with_context(|| format!("cannot write {}", output.display()))?;
    eprintln!(
        "zsentinel: wrote a {flavour} {kind} policy to {}",
        output.display()
    );
    Ok(())
}

fn guard(policy_path: PathBuf, workspace: Option<PathBuf>, command: Vec<OsString>) -> Result<()> {
    let policy = Policy::load(&policy_path)?;

    // 1. The workspace, if any: create it private (0700) before anything else.
    let workspace = match workspace.or_else(|| policy.workspace.clone()) {
        Some(path) => Some(Workspace::prepare(&path)?),
        None => None,
    };

    // 2. Resolve the policy's paths; the workspace is the writable root.
    let mut paths = sentinel_core::resolve_paths(&policy);
    if let Some(ws) = &workspace {
        paths.read_write.push(ws.root.clone());
    }
    for p in &paths.not_real {
        eprintln!(
            "zsentinel: note: {} is not a real path here (on Zainium OS it only \
             exists through libsys_resolver), skipped; use the /overlayer path",
            p.display()
        );
    }
    for p in &paths.missing {
        eprintln!(
            "zsentinel: note: {} does not exist here, skipped",
            p.display()
        );
    }

    // 3 + 4. Build the ruleset and lock this process in. No way back.
    match sentinel_core::apply(&paths)? {
        Enforcement::Full => eprintln!("zsentinel: policy \"{}\" enforced", policy.name),
        Enforcement::Partial => eprintln!(
            "zsentinel: warning: policy \"{}\" only partly enforced (old Landlock)",
            policy.name
        ),
    }

    // 5. Point HOME, TMPDIR and the XDG folders inside the workspace. This is
    //    for usability only: Landlock already denies /tmp whatever tools do.
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    if let Some(ws) = &workspace {
        eprintln!("zsentinel: workspace {}", ws.root.display());
        cmd.envs(ws.env()).current_dir(&ws.root);
    }

    // 6. exec() replaces this process with the program, which keeps the
    //    sandbox. It only returns if it failed.
    let err = cmd.exec();
    Err(err).with_context(|| format!("could not start {:?}", command[0]))
}
