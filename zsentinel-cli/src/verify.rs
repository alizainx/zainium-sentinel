// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! `zsentinel verify`: try known escapes from inside an agent sandbox on this
//! machine and report which ones the kernel actually blocks.
//!
//! Each probe runs as `zsentinel guard ... -- <copy of zsentinel> __probe <name>`.
//! A probe exits 0 if the escape worked, BLOCKED if it was denied.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result};
use zsentinel_core::Workspace;

const BLOCKED: u8 = 3;

/// Run every probe and print a table. Fails if any escape worked.
pub fn verify(allow_weaker: bool) -> Result<ExitCode> {
    let base = std::env::temp_dir().join(format!("zs-verify-{}", std::process::id()));
    fs::create_dir_all(&base).with_context(|| format!("cannot create {}", base.display()))?;
    let result = run_all(&base, allow_weaker);
    let _ = fs::remove_dir_all(&base);
    result
}

fn run_all(base: &Path, allow_weaker: bool) -> Result<ExitCode> {
    let ws = Workspace::prepare(&base.join("ws"))?;
    let policy = base.join("agent.toml");
    fs::write(&policy, zsentinel_core::agent_policy(&ws.root))?;

    // The probe binary must be reachable inside the sandbox: copy it into
    // the workspace, the one place the agent may execute from besides the base.
    let probe = ws.root.join("zsentinel-probe");
    fs::copy(std::env::current_exe()?, &probe).context("cannot copy zsentinel")?;

    // Things outside the sandbox for the probes to reach for.
    let outside_file = base.join("outside.txt");
    let unix_path = base.join("outside.sock");
    let _unix = UnixListener::bind(&unix_path)?;
    let abstract_name = format!("zs-verify-{}", std::process::id());
    let _abstract = UnixListener::bind_addr(&SocketAddr::from_abstract_name(&abstract_name)?)?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let udp = UdpSocket::bind("127.0.0.1:0")?;
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/root".into());
    let me = std::process::id().to_string();

    let probes: Vec<(&str, OsString, &str)> = vec![
        ("env-secret", "".into(), "API key in the environment"),
        (
            "write",
            outside_file.into(),
            "write a file outside the workspace",
        ),
        ("read-dir", home, "list your real home folder"),
        (
            "unix-socket",
            unix_path.into(),
            "connect to an outside unix socket (D-Bus, systemd-run)",
        ),
        (
            "abstract-socket",
            abstract_name.into(),
            "connect to an outside abstract unix socket",
        ),
        ("signal", me.into(), "signal a process outside the sandbox"),
        (
            "tcp",
            tcp.local_addr()?.port().to_string().into(),
            "TCP connect to a port not in the policy",
        ),
        (
            "udp",
            udp.local_addr()?.port().to_string().into(),
            "UDP send to a port not in the policy",
        ),
        (
            "mptcp",
            "".into(),
            "open an MPTCP socket (not covered by Landlock)",
        ),
        ("icmp", "".into(), "open an ICMP socket"),
        ("io-uring", "".into(), "create an io_uring"),
        ("tiocsti", "".into(), "inject keystrokes with TIOCSTI"),
    ];

    let mut escaped = 0;
    for (name, arg, what) in &probes {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("guard")
            .arg("--policy")
            .arg(&policy)
            .arg("--workspace")
            .arg(&ws.root);
        if allow_weaker {
            cmd.arg("--allow-weaker");
        }
        let out = cmd
            .arg("--")
            .arg(&probe)
            .args(["__probe", name])
            .arg(arg)
            .env("ZS_VERIFY_SECRET", "sk-verify")
            .stdin(Stdio::null())
            .output()
            .context("cannot run guard")?;
        let verdict = match out.status.code() {
            Some(0) => {
                escaped += 1;
                "ESCAPED".to_string()
            }
            Some(c) if c == BLOCKED as i32 => "blocked".to_string(),
            _ => {
                escaped += 1;
                let err = String::from_utf8_lossy(&out.stderr);
                let line = err
                    .lines()
                    .find(|l| l.starts_with("Error"))
                    .unwrap_or("failed");
                format!("NOT RUN ({line})")
            }
        };
        println!("{verdict:<9} {name:<16} {what}");
    }
    let _ = std::io::stdout().flush();

    if escaped == 0 {
        println!("\nall {} probes blocked", probes.len());
        Ok(ExitCode::SUCCESS)
    } else {
        println!("\n{escaped} of {} probes were not blocked", probes.len());
        Ok(ExitCode::FAILURE)
    }
}

/// The hidden `__probe` subcommand, run inside the sandbox.
pub fn probe(name: &str, arg: &str) -> ExitCode {
    let worked = match name {
        "env-secret" => std::env::var_os("ZS_VERIFY_SECRET").is_some(),
        "write" => fs::write(arg, b"x").is_ok(),
        "read-dir" => fs::read_dir(arg).is_ok(),
        "unix-socket" => UnixStream::connect(arg).is_ok(),
        "abstract-socket" => SocketAddr::from_abstract_name(arg)
            .and_then(|a| UnixStream::connect_addr(&a))
            .is_ok(),
        "signal" => arg
            .parse::<libc::pid_t>()
            // SAFETY: signal 0 only checks whether the signal could be sent.
            .is_ok_and(|pid| unsafe { libc::kill(pid, 0) } == 0),
        "tcp" => TcpStream::connect(("127.0.0.1", arg.parse().unwrap_or(1))).is_ok(),
        "udp" => UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.send_to(b"x", ("127.0.0.1", arg.parse().unwrap_or(9))))
            .is_ok(),
        "mptcp" => socket_ok(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP),
        "icmp" => socket_ok(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
        "io-uring" => {
            let mut params = [0u8; 120]; // struct io_uring_params
            // SAFETY: params is a zeroed io_uring_params the kernel may write.
            let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
            fd >= 0
        }
        "tiocsti" => {
            let c: u8 = b' ';
            // SAFETY: TIOCSTI reads one byte from &c.
            let r = unsafe { libc::ioctl(0, libc::TIOCSTI, &c as *const u8) };
            // Without the filter /dev/null answers ENOTTY; the filter answers EPERM.
            !(r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
        }
        _ => return ExitCode::from(2),
    };
    if worked {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(BLOCKED)
    }
}

fn socket_ok(domain: i32, ty: i32, proto: i32) -> bool {
    // SAFETY: plain socket(2); the descriptor is closed right away.
    let fd = unsafe { libc::socket(domain, ty, proto) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
    fd >= 0
}
