// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! zsentinel: the command-line tool.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

mod verify;
#[cfg(feature = "watch")]
mod watch;
use zsentinel_core::{Coverage, MIN_ABI, Policy, Workspace};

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
        /// The policy file, or the name of an installed one (`ai-agent-linux`).
        #[arg(short, long)]
        policy: PathBuf,
        /// Use this workspace instead of the one in the policy (one per agent).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Run an agent even when this kernel leaves known escapes open.
        #[arg(long)]
        allow_weaker: bool,
        /// The program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Try known escapes from inside an agent sandbox and report which this
    /// kernel blocks.
    Verify {
        /// Also run the probes when the kernel leaves known escapes open.
        #[arg(long)]
        allow_weaker: bool,
    },
    /// Run a program under guard and print every file it opens, program it
    /// runs and socket it uses (needs root: run with elevate).
    #[cfg(feature = "watch")]
    Watch {
        /// The policy file, or the name of an installed one.
        #[arg(short, long)]
        policy: PathBuf,
        /// Use this workspace instead of the one in the policy.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Run an agent even when this kernel leaves known escapes open.
        #[arg(long)]
        allow_weaker: bool,
        /// Write the events to this file instead of stderr.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// The program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    #[command(name = "__probe", hide = true)]
    Probe { name: String, arg: String },
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Verify { allow_weaker } => verify::verify(allow_weaker),
        #[cfg(feature = "watch")]
        Cmd::Watch {
            policy,
            workspace,
            allow_weaker,
            output,
            command,
        } => watch::watch(watch::Args {
            policy,
            workspace,
            allow_weaker,
            output,
            command,
        }),
        Cmd::Probe { name, arg } => Ok(verify::probe(&name, &arg)),
        Cmd::InitPolicy {
            output,
            force,
            agent,
            workspace,
        } => init_policy(output, force, agent, workspace).map(|()| ExitCode::SUCCESS),
        Cmd::Guard {
            policy,
            workspace,
            allow_weaker,
            command,
        } => guard(policy, workspace, allow_weaker, command).map(|()| ExitCode::SUCCESS),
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
    let flavour = if zsentinel_core::is_zainium() {
        "Zainium OS"
    } else {
        "Linux"
    };
    let (text, kind) = if agent || workspace.is_some() {
        let ws = workspace.unwrap_or_else(zsentinel_core::default_workspace);
        (zsentinel_core::agent_policy(&ws), "AI-agent")
    } else {
        (zsentinel_core::starter_policy().to_string(), "starter")
    };
    std::fs::write(&output, text).with_context(|| format!("cannot write {}", output.display()))?;
    eprintln!(
        "zsentinel: wrote a {flavour} {kind} policy to {}",
        output.display()
    );
    Ok(())
}

fn guard(
    policy_path: PathBuf,
    workspace: Option<PathBuf>,
    allow_weaker: bool,
    command: Vec<OsString>,
) -> Result<()> {
    let policy_path = zsentinel_core::find_policy(&policy_path, &zsentinel_core::policy_dirs())?;
    let policy = Policy::load(&policy_path)?;

    // The workspace, if any: create it private (0700) before anything else,
    // or with keep_home check the project folder. Then the agent's own
    // folders, which must exist before Landlock can grant them.
    let workspace = match workspace.or_else(|| policy.workspace.clone()) {
        Some(path) if policy.keep_home => Some(Workspace::project(&path, &policy.name)?),
        Some(path) => Some(Workspace::prepare(&path)?),
        None => None,
    };
    zsentinel_core::create_agent_dirs(&policy.agent_dirs)?;

    // What this kernel can enforce. An agent is not started if something
    // it needs is missing, unless the user accepts that with --allow-weaker.
    let cov = Coverage::detect();
    let gaps = if cov.abi >= MIN_ABI {
        cov.gaps(&policy.network)
    } else {
        Vec::new()
    };
    if !gaps.is_empty() {
        let list = gaps.join("\n  - ");
        if workspace.is_some() && !allow_weaker {
            bail!(
                "this kernel (Landlock ABI {}) leaves these open for an agent:\n  - {list}\n\
                 The agent was NOT started. Upgrade the kernel, or pass --allow-weaker \
                 to run it anyway.",
                cov.abi
            );
        }
        eprintln!(
            "zsentinel: warning: Landlock ABI {} leaves these open:\n  - {list}",
            cov.abi
        );
    }

    // Resolve the policy's paths; the workspace and its tmp are writable.
    let mut paths = zsentinel_core::resolve_paths(&policy);
    if let Some(ws) = &workspace {
        paths.read_write.push(ws.root.clone());
        if ws.keep_home {
            paths.read_write.push(ws.tmp.clone());
        }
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

    // Landlock, then seccomp for what Landlock does not cover. No way back.
    zsentinel_core::apply(&paths, &policy.network, cov)?;
    zsentinel_core::seccomp::install(!policy.network.udp_connect.is_empty())?;
    eprintln!(
        "zsentinel: policy \"{}\" enforced (Landlock ABI {})",
        policy.name, cov.abi
    );

    // A clean environment: the allowlist, then (for an agent) TMPDIR, and
    // unless keep_home also HOME and the XDG folders, inside the workspace.
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .env_clear()
        .envs(zsentinel_core::env::allowed_env(&policy.env_allow));
    if let Some(ws) = &workspace {
        eprintln!("zsentinel: workspace {}", ws.root.display());
        cmd.envs(ws.env()).current_dir(&ws.root);
    }

    // File descriptors opened before Landlock are not covered by it, so
    // none but stdin, stdout and stderr survive the exec.
    close_inherited_fds()?;

    // exec() replaces this process with the program, which keeps the
    // sandbox. It only returns if it failed.
    let err = cmd.exec();
    Err(err).with_context(|| format!("could not start {:?}", command[0]))
}

/// Mark every descriptor above stderr close-on-exec (Linux 5.11+).
fn close_inherited_fds() -> Result<()> {
    // SAFETY: close_range only changes descriptor flags; it touches no memory.
    let r = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if r != 0 {
        bail!(
            "could not close inherited file descriptors: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}
