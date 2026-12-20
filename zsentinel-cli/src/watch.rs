// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! `zsentinel watch`: run a program under `zsentinel run` and print every file it
//! opens, every program it executes and every socket it connects or binds,
//! as the kernel sees them.
//!
//! Loading eBPF needs root, the program does not. So `watch` is started with
//! elevate (or sudo) and does this, in order:
//!   1. create a cgroup and look up struct offsets in the kernel's BTF
//!   2. load the probe with those values and attach it
//!   3. start `zsentinel run ...` in the cgroup, as the user who ran elevate
//!   4. print events until that program exits, then remove the cgroup

use std::ffi::{CStr, CString, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use aya::{
    Btf, EbpfLoader,
    maps::{Array, RingBuf},
    programs::FEntry,
};
use zsentinel_common::{
    Event, FLAG_EXEC, FMODE_READ, FMODE_WRITE, KIND_BIND, KIND_CONNECT, KIND_OPEN,
};

static PROBE: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../target/bpfel-unknown-none/release/sentinel-ebpf"
));

const HOOKS: [(&str, &str); 3] = [
    ("file_open", "security_file_open"),
    ("socket_connect", "security_socket_connect"),
    ("socket_bind", "security_socket_bind"),
];

/// The user who ran elevate, and what their session should look like.
struct User {
    uid: libc::uid_t,
    gid: libc::gid_t,
    groups: Vec<libc::gid_t>,
    name: String,
    home: OsString,
    shell: OsString,
}

pub struct Args {
    pub policy: PathBuf,
    pub workspace: Option<PathBuf>,
    pub allow_weaker: bool,
    pub output: Option<PathBuf>,
    pub command: Vec<OsString>,
}

pub fn watch(args: Args) -> Result<ExitCode> {
    // SAFETY: geteuid never fails.
    if unsafe { libc::geteuid() } != 0 {
        bail!("zsentinel watch loads an eBPF probe, which needs root: run it with elevate");
    }
    let user = invoking_user()?;

    let mut out: Box<dyn Write> = match &args.output {
        Some(path) => {
            let f =
                File::create(path).with_context(|| format!("cannot create {}", path.display()))?;
            // The file belongs to the user, not root.
            std::os::unix::fs::fchown(&f, Some(user.uid), Some(user.gid))?;
            Box::new(io::BufWriter::new(f))
        }
        None => Box::new(io::stderr()),
    };

    let cgroup = Cgroup::create()?;
    let result = run(&args, &user, &cgroup, &mut out);
    out.flush()?;
    cgroup.remove();
    result
}

fn run(args: &Args, user: &User, cgroup: &Cgroup, out: &mut dyn Write) -> Result<ExitCode> {
    // Offsets of the struct fields the probe reads, on this kernel.
    let offsets = zsentinel_core::btf::Btf::from_sys_fs()?;
    let f_path = offsets.member_offset("file", "f_path")?;
    let f_mode = offsets.member_offset("file", "f_mode")?;
    let f_flags = offsets.member_offset("file", "f_flags")?;
    let path_mnt = offsets.member_offset("path", "mnt")?;
    let mount_mnt = offsets.member_offset("mount", "mnt")?;
    let mount_mnt_ns = offsets.member_offset("mount", "mnt_ns")?;
    let task_nsproxy = offsets.member_offset("task_struct", "nsproxy")?;
    let nsproxy_mnt_ns = offsets.member_offset("nsproxy", "mnt_ns")?;
    let sock_type = offsets.member_offset("socket", "type")?;

    // Load and attach before the program starts, so nothing is missed.
    let btf = Btf::from_sys_fs().context("cannot read the kernel's BTF")?;
    let mut ebpf = EbpfLoader::new()
        .override_global("CGROUP_ID", &cgroup.id, true)
        .override_global("FILE_F_PATH", &f_path, true)
        .override_global("FILE_F_MODE", &f_mode, true)
        .override_global("FILE_F_FLAGS", &f_flags, true)
        .override_global("PATH_MNT", &path_mnt, true)
        .override_global("MOUNT_MNT", &mount_mnt, true)
        .override_global("MOUNT_MNT_NS", &mount_mnt_ns, true)
        .override_global("TASK_NSPROXY", &task_nsproxy, true)
        .override_global("NSPROXY_MNT_NS", &nsproxy_mnt_ns, true)
        .override_global("SOCKET_TYPE", &sock_type, true)
        .load(PROBE)
        .context("the kernel rejected the eBPF probe")?;
    for (prog, function) in HOOKS {
        let p: &mut FEntry = ebpf
            .program_mut(prog)
            .with_context(|| format!("probe has no program {prog}"))?
            .try_into()?;
        p.load(function, &btf)
            .with_context(|| format!("cannot load the {function} hook"))?;
        p.attach()
            .with_context(|| format!("cannot attach to {function}"))?;
    }
    let mut ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;

    // The program, through zsentinel run, in the cgroup, as the user.
    let mut child = run_command(args, user, cgroup)?
        .spawn()
        .context("cannot start zsentinel run")?;
    // Ctrl-C is for the program. We stop when it exits.
    // SAFETY: setting a signal to SIG_IGN has no handler to get wrong.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }

    // Print events until the program is gone.
    let status = loop {
        let mut pfd = libc::pollfd {
            fd: ring.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut pfd, 1, 200) };
        drain(&mut ring, out)?;
        if let Some(status) = child.try_wait()? {
            drain(&mut ring, out)?;
            break status;
        }
    };

    let dropped: Array<_, u64> = Array::try_from(ebpf.map("DROPPED").context("no DROPPED map")?)?;
    let dropped = dropped.get(&0, 0).unwrap_or(0);
    if dropped > 0 {
        eprintln!("zsentinel: warning: {dropped} events were lost (the buffer was full)");
        // learn reads this back and marks the policy as incomplete.
        writeln!(out, "{}{dropped}", zsentinel_core::learn::LOST_PREFIX)?;
    }

    Ok(match (status.code(), status.signal()) {
        (Some(code), _) => ExitCode::from(code as u8),
        (None, Some(sig)) => ExitCode::from(128 + sig as u8),
        _ => ExitCode::FAILURE,
    })
}

fn drain(ring: &mut RingBuf<aya::maps::MapData>, out: &mut dyn Write) -> Result<()> {
    while let Some(item) = ring.next() {
        if item.len() < size_of::<Event>() {
            continue;
        }
        // SAFETY: the probe wrote a whole Event; it is plain old data, and
        // read_unaligned does not care about the buffer's alignment.
        let e: Event = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const Event) };
        writeln!(out, "{}", format_event(&e))?;
    }
    Ok(())
}

fn format_event(e: &Event) -> String {
    let comm_end = e.comm.iter().position(|&b| b == 0).unwrap_or(e.comm.len());
    let comm = String::from_utf8_lossy(&e.comm[..comm_end]);
    let what = match e.kind {
        KIND_OPEN => {
            // d_path's length counts the trailing NUL.
            let len = (e.path_len as usize).saturating_sub(1).min(e.path.len());
            let path = String::from_utf8_lossy(&e.path[..len]);
            let path = if len == 0 { "?".into() } else { path };
            let verb = if e.flags & FLAG_EXEC != 0 {
                "exec "
            } else {
                match (e.mode & FMODE_READ != 0, e.mode & FMODE_WRITE != 0) {
                    (true, true) => "rw   ",
                    (false, true) => "write",
                    _ => "read ",
                }
            };
            format!("{verb} {path}")
        }
        KIND_CONNECT | KIND_BIND => {
            let verb = if e.kind == KIND_CONNECT {
                "connect"
            } else {
                "bind"
            };
            format!("{verb} {}", socket_target(e))
        }
        k => format!("unknown event {k}"),
    };
    format!("{:>7} {comm:<15} {what}", e.pid)
}

fn socket_target(e: &Event) -> String {
    let proto = match e.mode as i32 {
        libc::SOCK_STREAM => "tcp",
        libc::SOCK_DGRAM => "udp",
        _ => "sock",
    };
    match e.family as i32 {
        libc::AF_INET => {
            let ip = Ipv4Addr::new(e.addr[0], e.addr[1], e.addr[2], e.addr[3]);
            format!("{proto} {ip}:{}", e.port)
        }
        libc::AF_INET6 => format!("{proto} [{}]:{}", Ipv6Addr::from(e.addr), e.port),
        libc::AF_UNIX => {
            let len = (e.path_len as usize).min(e.path.len());
            let raw = &e.path[..len];
            match raw.first() {
                None => "unix (unnamed)".to_string(),
                // Abstract names start with a NUL and are not terminated.
                Some(0) => format!("unix @{}", String::from_utf8_lossy(&raw[1..])),
                Some(_) => {
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    format!("unix {}", String::from_utf8_lossy(&raw[..end]))
                }
            }
        }
        f => format!("family {f}"),
    }
}

/// `zsentinel run ...` with the same options, run as the user.
fn run_command(args: &Args, user: &User, cgroup: &Cgroup) -> Result<Command> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("run").arg("-p").arg(&args.policy);
    if let Some(ws) = &args.workspace {
        cmd.arg("-C").arg(ws);
    }
    if args.allow_weaker {
        cmd.arg("--allow-weaker");
    }
    cmd.arg("--").args(&args.command);
    as_user(&mut cmd, user, Some(cgroup.procs_fd));
    Ok(cmd)
}

/// Run `cmd` as `user` with their HOME (elevate gives root's; run's env
/// allowlist passes these through), joining the cgroup behind `procs` first.
fn as_user(cmd: &mut Command, user: &User, procs: Option<libc::c_int>) {
    cmd.env("HOME", &user.home)
        .env("USER", &user.name)
        .env("LOGNAME", &user.name)
        .env("SHELL", &user.shell);
    let (uid, gid, groups) = (user.uid, user.gid, user.groups.clone());
    // SAFETY: the closure runs between fork and exec, so it only makes raw
    // syscalls on data prepared beforehand; it allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            // Join the cgroup ("0" means this process) while still root.
            let joined = procs.is_none_or(|fd| libc::write(fd, b"0".as_ptr().cast(), 1) == 1);
            if !joined
                || libc::setgroups(groups.len(), groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// `zsentinel learn` with a program: watch it into `events`, then run
/// `zsentinel learn --from events` as the user, so the policy is built
/// with their HOME and belongs to them. `learn_args` are the options for
/// that second step.
pub fn learn(args: Args, learn_args: Vec<OsString>) -> Result<ExitCode> {
    let user = invoking_user()?;
    let program = watch(args)?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("learn").args(&learn_args);
    as_user(&mut cmd, &user, None);
    let status = cmd
        .status()
        .context("cannot start zsentinel learn --from")?;
    if program != ExitCode::SUCCESS {
        eprintln!(
            "zsentinel: note: the program did not exit cleanly; the policy covers what it did up to then"
        );
    }
    Ok(if status.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The uid sudo reports in SUDO_UID, or else the login uid the kernel keeps
/// for this session (/proc/self/loginuid). elevate sets no SUDO_UID, and the
/// login uid survives elevate and sudo and cannot be changed by the process.
fn invoking_uid() -> Result<libc::uid_t> {
    if let Ok(v) = std::env::var("SUDO_UID") {
        return v
            .parse()
            .with_context(|| format!("SUDO_UID={v} is not a number"));
    }
    let v = fs::read_to_string("/proc/self/loginuid").context("cannot read /proc/self/loginuid")?;
    let uid: libc::uid_t = v.trim().parse().context("loginuid is not a number")?;
    if uid == libc::uid_t::MAX {
        bail!("this session has no login uid: run watch with elevate from your own login");
    }
    Ok(uid)
}

/// The user who ran elevate, from their passwd entry.
fn invoking_user() -> Result<User> {
    let uid = invoking_uid()?;
    if uid == 0 {
        bail!("refusing to run the watched program as root; run elevate from your own account");
    }

    let mut buf = vec![0u8; 16 * 1024];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: pw, buf and found are valid for the call; on success pw's
    // strings point into buf, which outlives their use below.
    let r =
        unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut found) };
    if r != 0 || found.is_null() {
        bail!("no passwd entry for uid {uid}");
    }
    let s = |p: *const libc::c_char| unsafe { CStr::from_ptr(p) }.to_owned();
    let (name, home, shell) = (s(pw.pw_name), s(pw.pw_dir), s(pw.pw_shell));
    let gid = pw.pw_gid;

    let mut groups = vec![0 as libc::gid_t; 256];
    let mut n = groups.len() as libc::c_int;
    // SAFETY: groups has room for n entries.
    if unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut n) } < 0 {
        bail!("{} is in more than 256 groups", name.to_string_lossy());
    }
    groups.truncate(n as usize);

    let os = |c: CString| OsString::from_vec(c.into_bytes());
    Ok(User {
        uid,
        gid,
        groups,
        name: name.to_string_lossy().into_owned(),
        home: os(home),
        shell: os(shell),
    })
}

/// A cgroup v2 directory just for this run. Its inode number is the id
/// bpf_get_current_cgroup_id() returns for tasks inside it.
struct Cgroup {
    path: PathBuf,
    id: u64,
    procs_fd: libc::c_int,
}

impl Cgroup {
    fn create() -> Result<Self> {
        let root = Path::new("/sys/fs/cgroup");
        if !root.join("cgroup.controllers").exists() {
            bail!("cgroup v2 is not mounted at /sys/fs/cgroup");
        }
        let path = root.join(format!("zsentinel-{}", std::process::id()));
        fs::create_dir(&path).with_context(|| format!("cannot create {}", path.display()))?;
        let id = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path)?);
        let procs = fs::OpenOptions::new()
            .write(true)
            .open(path.join("cgroup.procs"))
            .with_context(|| format!("cannot open {}/cgroup.procs", path.display()))?;
        Ok(Self {
            path,
            id,
            procs_fd: procs.into_raw_fd(),
        })
    }

    fn remove(&self) {
        // SAFETY: closing our own descriptor.
        unsafe { libc::close(self.procs_fd) };
        if let Err(e) = fs::remove_dir(&self.path) {
            eprintln!(
                "zsentinel: warning: could not remove {} ({e}); a process the program \
                 started may still be running in it",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: u32) -> Event {
        let mut e: Event = unsafe { std::mem::zeroed() };
        e.kind = kind;
        e.pid = 42;
        e.comm[..2].copy_from_slice(b"sh");
        e
    }

    #[test]
    fn formats_opens_and_execs() {
        let mut e = event(KIND_OPEN);
        let p = b"/etc/hosts\0";
        e.path[..p.len()].copy_from_slice(p);
        e.path_len = p.len() as u32;
        e.mode = FMODE_READ;
        assert!(format_event(&e).ends_with("sh              read  /etc/hosts"));
        e.flags = FLAG_EXEC;
        assert!(format_event(&e).ends_with("exec  /etc/hosts"));
    }

    #[test]
    fn formats_sockets() {
        let mut e = event(KIND_CONNECT);
        e.family = libc::AF_INET as u16;
        e.mode = libc::SOCK_STREAM as u32;
        e.addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        e.port = 443;
        assert!(format_event(&e).ends_with("connect tcp 1.1.1.1:443"));

        let mut e = event(KIND_CONNECT);
        e.family = libc::AF_UNIX as u16;
        let p = b"\0bus";
        e.path[..p.len()].copy_from_slice(p);
        e.path_len = p.len() as u32;
        assert!(format_event(&e).ends_with("connect unix @bus"));
    }
}
