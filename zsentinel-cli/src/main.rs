// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! zsentinel: the command-line tool.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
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
    /// Run a program in its sandbox: `zsentinel run claude`.
    #[command(alias = "guard")]
    Run(RunArgs),
    /// Try known escapes from inside an agent sandbox and report which this
    /// machine blocks.
    #[command(alias = "verify")]
    Check {
        /// Also run the probes when the kernel leaves known escapes open.
        #[arg(long)]
        allow_weaker: bool,
    },
    /// List the installed policies, the names `run -p` takes.
    List,
    /// Write a starter policy file you can edit.
    #[command(alias = "init-policy")]
    Init {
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
        #[arg(short = 'C', long = "dir", alias = "workspace")]
        dir: Option<PathBuf>,
    },
    /// Like run, and print every file the program opens, program it runs
    /// and socket it uses (needs root: run with elevate).
    #[cfg(feature = "watch")]
    Watch {
        #[command(flatten)]
        run: RunArgs,
        /// Write the events to this file instead of stderr.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    #[command(name = "__probe", hide = true)]
    Probe { name: String, arg: String },
}

/// What run and watch take.
#[derive(clap::Args)]
struct RunArgs {
    /// The policy: a file, or the name of an installed one. Default: the
    /// one named after the program (`claude` for `claude`).
    #[arg(short, long)]
    policy: Option<PathBuf>,
    /// The project or workspace folder, instead of the policy's.
    #[arg(short = 'C', long = "dir", alias = "workspace")]
    dir: Option<PathBuf>,
    /// Run an agent even when this kernel leaves known escapes open.
    #[arg(long)]
    allow_weaker: bool,
    /// The program and its arguments. Everything after the program goes to
    /// it, so `zsentinel run claude -p hi` passes `-p hi` to claude.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<OsString>,
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Check { allow_weaker } => verify::verify(allow_weaker),
        #[cfg(feature = "watch")]
        Cmd::Watch { run, output } => watch::watch(watch::Args {
            policy: policy_for(
                run.policy.as_deref(),
                &run.command,
                &zsentinel_core::policy_dirs(),
            )?,
            workspace: run.dir,
            allow_weaker: run.allow_weaker,
            output,
            command: run.command,
        }),
        Cmd::Probe { name, arg } => Ok(verify::probe(&name, &arg)),
        Cmd::List => list().map(|()| ExitCode::SUCCESS),
        Cmd::Init {
            output,
            force,
            agent,
            dir,
        } => init_policy(output, force, agent, dir).map(|()| ExitCode::SUCCESS),
        Cmd::Run(run) => {
            let policy = policy_for(
                run.policy.as_deref(),
                &run.command,
                &zsentinel_core::policy_dirs(),
            )?;
            run_sandboxed(policy, run.dir, run.allow_weaker, run.command)
                .map(|()| ExitCode::SUCCESS)
        }
    }
}

/// The policy file for `-p`, or without it the installed policy named
/// after the program. Never a policy file that merely sits in the current
/// folder under the program's name.
fn policy_for(arg: Option<&Path>, command: &[OsString], dirs: &[PathBuf]) -> Result<PathBuf> {
    if let Some(arg) = arg {
        return zsentinel_core::find_policy(arg, dirs);
    }
    let name = Path::new(&command[0])
        .file_name()
        .context("the program has no file name")?;
    zsentinel_core::find_installed_policy(Path::new(name), dirs).with_context(|| {
        format!(
            "no policy is named after {}: pass one with -p (zsentinel list shows them)",
            name.to_string_lossy()
        )
    })
}

/// Each policy folder, and the policies in it with the first line of
/// their header comment.
fn list() -> Result<()> {
    let mut out = String::new();
    for dir in zsentinel_core::policy_dirs() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            out += &format!("{} (none)\n", dir.display());
            continue;
        };
        out += &format!("{}\n", dir.display());
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "toml"))
            .collect();
        files.sort();
        for file in files {
            let name = file.file_stem().unwrap_or_default().to_string_lossy();
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            let about = text
                .lines()
                .next()
                .and_then(|l| l.strip_prefix('#'))
                .map(|l| l.trim().trim_start_matches("zsentinel policy:").trim())
                .unwrap_or("")
                .trim_end_matches('.');
            out += &format!("  {name:<16} {about}\n");
        }
    }
    // `zsentinel list | head` closes the pipe early; that's not an error.
    match std::io::stdout().write_all(out.as_bytes()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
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

fn run_sandboxed(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(argv: &[&str]) -> RunArgs {
        match Cli::try_parse_from(argv).unwrap().command {
            Cmd::Run(r) => r,
            _ => panic!("not run: {argv:?}"),
        }
    }

    #[test]
    fn flags_after_the_program_go_to_the_program() {
        let r = run_args(&["zsentinel", "run", "claude", "-p", "hi"]);
        assert!(r.policy.is_none());
        assert_eq!(r.command, ["claude", "-p", "hi"]);

        let r = run_args(&[
            "zsentinel",
            "run",
            "-p",
            "build",
            "-C",
            "/w",
            "--",
            "cargo",
            "-q",
        ]);
        assert_eq!(r.policy, Some(PathBuf::from("build")));
        assert_eq!(r.dir, Some(PathBuf::from("/w")));
        assert_eq!(r.command, ["cargo", "-q"]);
    }

    #[test]
    fn old_names_still_work() {
        let r = run_args(&[
            "zsentinel",
            "guard",
            "-p",
            "x",
            "--workspace",
            "/w",
            "--",
            "true",
        ]);
        assert_eq!(r.dir, Some(PathBuf::from("/w")));
        assert!(matches!(
            Cli::try_parse_from(["zsentinel", "verify"])
                .unwrap()
                .command,
            Cmd::Check { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["zsentinel", "init-policy", "--agent"])
                .unwrap()
                .command,
            Cmd::Init { agent: true, .. }
        ));
    }

    #[test]
    fn run_needs_a_program() {
        assert!(Cli::try_parse_from(["zsentinel", "run"]).is_err());
        assert!(Cli::try_parse_from(["zsentinel", "run", "-p", "x"]).is_err());
    }

    #[test]
    fn the_policy_is_named_after_the_program_file() {
        let dir = std::env::temp_dir().join(format!("zs-pf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("claude.toml"), "").unwrap();
        let dirs = [dir.clone()];
        let found = |prog: &str| policy_for(None, &[prog.into()], &dirs);
        assert_eq!(
            found("/home/u/.local/bin/claude").unwrap(),
            dir.join("claude.toml")
        );
        let err = format!("{:#}", found("sh").unwrap_err());
        assert!(err.contains("no policy is named after sh"), "{err}");
        // -p wins over the program name.
        let p = policy_for(Some(Path::new("/x.toml")), &["claude".into()], &dirs).unwrap();
        assert_eq!(p, PathBuf::from("/x.toml"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
