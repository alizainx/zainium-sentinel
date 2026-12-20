// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! Turn what `zsentinel watch` saw into a policy.
//!
//! The input is watch's text output, one event per line. The result is the
//! base policy plus folders and ports for what the program did that the
//! base didn't allow. Secrets are never granted, only listed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::policy::Policy;

/// How watch marks lost events at the end of its output.
pub const LOST_PREFIX: &str = "# zsentinel: events lost: ";

/// The lost-events count watch wrote into `log`, if any.
pub fn lost_events(log: &str) -> u64 {
    log.lines()
        .filter_map(|l| l.strip_prefix(LOST_PREFIX)?.trim().parse::<u64>().ok())
        .sum()
}

/// One line of watch output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A file opened: read, write, read-write or executed.
    Open {
        path: PathBuf,
        write: bool,
    },
    Connect {
        proto: String,
        target: String,
    },
    Bind {
        proto: String,
        target: String,
    },
}

/// Parse `   1234 comm            verb  target`. Lines that aren't events
/// (blank, warnings) give None.
pub fn parse_line(line: &str) -> Option<Event> {
    let rest = line.trim_start();
    let (pid, rest) = rest.split_once(' ')?;
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // The program name is padded to 15 characters, and may hold spaces.
    let rest = &rest[rest.char_indices().nth(15)?.0..];
    let rest = rest.strip_prefix(' ')?;
    let (verb, target) = rest.split_once(' ')?;
    let target = target.trim_start();
    match verb {
        "read" | "exec" | "write" | "rw" => {
            if target == "?" || !target.starts_with('/') {
                return None;
            }
            Some(Event::Open {
                path: PathBuf::from(target),
                write: verb == "write" || verb == "rw",
            })
        }
        "connect" | "bind" => {
            let (proto, target) = target.split_once(' ')?;
            let (proto, target) = (proto.to_string(), target.to_string());
            Some(if verb == "connect" {
                Event::Connect { proto, target }
            } else {
                Event::Bind { proto, target }
            })
        }
        _ => None,
    }
}

/// What the base policy already allows, resolved to real paths.
pub struct Allowed {
    pub read_only: Vec<PathBuf>,
    pub read_write: Vec<PathBuf>,
    pub home: PathBuf,
    /// The workspace, where .env files are the program's own.
    pub workspace: Option<PathBuf>,
}

/// One path rule to add, with what led to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub write: bool,
    pub events: usize,
    pub example: PathBuf,
}

/// The rules and ports learned, and what was seen but not granted.
#[derive(Debug, Default)]
pub struct Learned {
    pub paths: BTreeMap<PathBuf, Rule>,
    pub tcp_connect: BTreeSet<u16>,
    pub tcp_bind: BTreeSet<u16>,
    pub udp_connect: BTreeSet<u16>,
    /// Path or socket → (reason, count).
    pub not_granted: BTreeMap<String, (&'static str, usize)>,
}

/// Secrets under HOME that a learned policy never grants.
const SECRETS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".local/share/keyrings",
    ".password-store",
    ".git-credentials",
];

/// Folders in HOME that hold one folder per program, so a rule goes one
/// level deeper: ~/.config/goose, not ~/.config.
const CONTAINERS: &[&str] = &[
    ".config",
    ".cache",
    ".local/share",
    ".local/state",
    ".local/lib",
    ".local/bin",
];

pub fn learn(events: &[Event], allowed: &Allowed) -> Learned {
    let mut out = Learned::default();
    for event in events {
        match event {
            Event::Open { path, write } => add_open(&mut out, path, *write, allowed),
            Event::Connect { proto, target } => {
                let Some(port) = port_of(target) else {
                    let key = format!("connect {proto} {target}");
                    not_granted(&mut out, key, "unix sockets are not granted");
                    continue;
                };
                match proto.as_str() {
                    "tcp" => {
                        out.tcp_connect.insert(port);
                    }
                    // run opens 65535 itself for musl's address check.
                    "udp" if port != 65535 => {
                        out.udp_connect.insert(port);
                    }
                    _ => {}
                }
            }
            Event::Bind { proto, target } => {
                if let Some(port) = port_of(target).filter(|&p| p != 0) {
                    if proto == "tcp" {
                        out.tcp_bind.insert(port);
                    }
                }
            }
        }
    }
    drop_covered(&mut out.paths);
    out
}

/// The port of `1.2.3.4:443` or `[::1]:53`; None for unix sockets.
fn port_of(target: &str) -> Option<u16> {
    target.rsplit_once(':')?.1.parse().ok()
}

fn add_open(out: &mut Learned, path: &Path, write: bool, allowed: &Allowed) {
    let covered = |list: &[PathBuf]| list.iter().any(|a| path.starts_with(a));
    if covered(&allowed.read_write) || (!write && covered(&allowed.read_only)) {
        return;
    }
    if write && covered(&allowed.read_only) {
        let key = format!("write {}", path.display());
        not_granted(out, key, "the base policy has this read-only");
        return;
    }
    if let Some(reason) = secret(path, allowed) {
        not_granted(out, path.display().to_string(), reason);
        return;
    }
    let Some(rule_path) = rule_path(path, &allowed.home) else {
        not_granted(
            out,
            path.display().to_string(),
            "HOME itself is never granted",
        );
        return;
    };
    let rule = out.paths.entry(rule_path).or_insert(Rule {
        write: false,
        events: 0,
        example: path.to_path_buf(),
    });
    rule.write |= write;
    rule.events += 1;
}

fn not_granted(out: &mut Learned, key: String, reason: &'static str) {
    out.not_granted.entry(key).or_insert((reason, 0)).1 += 1;
}

fn secret(path: &Path, allowed: &Allowed) -> Option<&'static str> {
    if let Ok(rel) = path.strip_prefix(&allowed.home) {
        if SECRETS.iter().any(|s| rel.starts_with(s)) {
            return Some("a secret, never granted");
        }
    }
    let in_workspace = allowed
        .workspace
        .as_ref()
        .is_some_and(|w| path.starts_with(w));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !in_workspace && (name == ".env" || name.starts_with(".env.")) {
        return Some("a .env file outside the workspace, never granted");
    }
    None
}

/// The folder (or file) to grant for `path`: /proc for anything in /proc,
/// the device itself in /dev, the program's folder under HOME, and the
/// containing folder elsewhere. None for HOME itself.
fn rule_path(path: &Path, home: &Path) -> Option<PathBuf> {
    if path.starts_with("/proc") {
        return Some(PathBuf::from("/proc"));
    }
    if path.starts_with("/dev") {
        return Some(path.to_path_buf());
    }
    if let Ok(rel) = path.strip_prefix(home) {
        let parts: Vec<Component> = rel.components().collect();
        if parts.is_empty() {
            return None;
        }
        let depth = CONTAINERS
            .iter()
            .filter(|c| rel.starts_with(c) && rel != Path::new(c))
            .map(|c| Path::new(c).components().count() + 1)
            .max()
            .unwrap_or(1);
        let keep: PathBuf = parts.iter().take(depth).collect();
        return Some(home.join(keep));
    }
    if path.is_dir() {
        return Some(path.to_path_buf());
    }
    path.parent().map(Path::to_path_buf)
}

/// Remove rules inside another rule that grants as much.
fn drop_covered(paths: &mut BTreeMap<PathBuf, Rule>) {
    let all: Vec<(PathBuf, bool)> = paths.iter().map(|(p, r)| (p.clone(), r.write)).collect();
    paths.retain(|p, r| {
        !all.iter()
            .any(|(q, w)| q != p && p.starts_with(q) && (*w || !r.write))
    });
}

/// The learned policy as TOML: the base's settings with the new folders
/// and ports added, every addition commented.
pub fn render(base: &Policy, learned: &Learned, home: &Path, dropped: u64) -> String {
    let q = |s: String| toml::Value::String(s).to_string();
    let show = |p: &Path| match p.strip_prefix(home) {
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => p.display().to_string(),
    };
    let mut t = String::new();
    t += "# Learned by zsentinel learn from what the program did. Read it before\n";
    t += "# using it: it allows what one run needed, which may be more or less\n";
    t += "# than the next run needs.\n";
    if dropped > 0 {
        t += &format!(
            "#\n# WARNING: {dropped} events were lost while watching, so this policy\n\
             # is missing whatever they were. Run learn again.\n"
        );
    }
    t += &format!("\nname = {}\n", q(format!("{}-learned", base.name)));
    if base.system {
        t += "system = true\n";
    }
    if let Some(ws) = &base.workspace {
        t += &format!("workspace = {}\n", q(ws.display().to_string()));
    }
    if base.keep_home {
        t += "keep_home = true\n";
    }
    // Where each learned rule goes. A folder the program wrote under HOME
    // becomes an agent_dir, so it is created when a later run needs it and
    // it doesn't exist yet; a file there, or anything elsewhere, stays a
    // path rule.
    let kind = |p: &Path, r: &Rule| match (r.write, p.starts_with(home) && !p.is_file()) {
        (true, true) => Kind::AgentDir,
        (true, false) => Kind::ReadWrite,
        (false, _) => Kind::ReadOnly,
    };
    let list = |t: &mut String, key: &str, base: &[PathBuf], want: Kind| {
        let new: Vec<(&PathBuf, &Rule)> = learned
            .paths
            .iter()
            .filter(|(p, r)| kind(p, r) == want)
            .collect();
        if base.is_empty() && new.is_empty() {
            return;
        }
        *t += &format!("\n{key} = [\n");
        for p in base {
            *t += &format!("    {},\n", q(p.display().to_string()));
        }
        for (p, r) in new {
            let e = if r.events == 1 { "event" } else { "events" };
            *t += &format!(
                "    {},  # learned: {} {e}, e.g. {}\n",
                q(show(p)),
                r.events,
                show(&r.example)
            );
        }
        *t += "]\n";
    };
    list(&mut t, "agent_dirs", &base.agent_dirs, Kind::AgentDir);
    list(
        &mut t,
        "read_only_paths",
        &base.read_only_paths,
        Kind::ReadOnly,
    );
    list(
        &mut t,
        "read_write_paths",
        &base.read_write_paths,
        Kind::ReadWrite,
    );
    if !base.env_allow.is_empty() {
        let vars: Vec<String> = base.env_allow.iter().map(|v| q(v.clone())).collect();
        t += &format!("\nenv_allow = [{}]\n", vars.join(", "));
    }
    let ports = |base: &[u16], new: &BTreeSet<u16>| {
        let all: BTreeSet<u16> = base.iter().copied().chain(new.iter().copied()).collect();
        let s: Vec<String> = all.iter().map(u16::to_string).collect();
        format!("[{}]", s.join(", "))
    };
    let n = &base.network;
    t += "\n[network]\n";
    t += &format!(
        "tcp_connect = {}\n",
        ports(&n.tcp_connect, &learned.tcp_connect)
    );
    t += &format!("tcp_bind = {}\n", ports(&n.tcp_bind, &learned.tcp_bind));
    t += &format!(
        "udp_connect = {}\n",
        ports(&n.udp_connect, &learned.udp_connect)
    );
    if !learned.not_granted.is_empty() {
        t += "\n# Seen but not granted:\n";
        for (what, (why, count)) in &learned.not_granted {
            t += &format!("#   {what}  ({why}, {count}x)\n");
        }
    }
    t
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    AgentDir,
    ReadOnly,
    ReadWrite,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> Allowed {
        Allowed {
            read_only: vec![PathBuf::from("/usr")],
            read_write: vec![
                PathBuf::from("/home/u/proj"),
                PathBuf::from("/home/u/.claude"),
            ],
            home: PathBuf::from("/home/u"),
            workspace: Some(PathBuf::from("/home/u/proj")),
        }
    }

    fn events(lines: &str) -> Vec<Event> {
        lines.lines().filter_map(parse_line).collect()
    }

    #[test]
    fn parses_watch_lines() {
        let e = events(
            "   4242 sh              exec  /usr/bin/cat\n\
             zsentinel: note: not an event\n\
               4243 my prog name    rw    /home/u/a b.txt\n\
               4244 curl            connect tcp 1.1.1.1:443\n\
               4245 node            bind tcp [::]:49374\n\
               4246 x               read  ?\n",
        );
        assert_eq!(
            e,
            [
                Event::Open {
                    path: "/usr/bin/cat".into(),
                    write: false
                },
                Event::Open {
                    path: "/home/u/a b.txt".into(),
                    write: true
                },
                Event::Connect {
                    proto: "tcp".into(),
                    target: "1.1.1.1:443".into()
                },
                Event::Bind {
                    proto: "tcp".into(),
                    target: "[::]:49374".into()
                },
            ]
        );
    }

    #[test]
    fn learns_folders_ports_and_skips_what_is_allowed() {
        let l = learn(
            &events(
                "      1 a               read  /usr/lib/libc.so\n\
                       1 a               read  /home/u/.npm/_cacache/index/x\n\
                       1 a               write /home/u/.npm/_logs/1.log\n\
                       1 a               read  /home/u/.config/goose/config.yaml\n\
                       1 a               read  /home/u/.gitconfig\n\
                       1 a               write /home/u/proj/out.txt\n\
                       1 a               read  /proc/77/status\n\
                       1 a               rw    /dev/tty\n\
                       1 a               connect tcp 1.1.1.1:443\n\
                       1 a               connect udp 127.0.0.1:65535\n\
                       1 a               connect udp 9.9.9.9:53\n\
                       1 a               bind tcp 0.0.0.0:0\n",
            ),
            &allowed(),
        );
        let paths: Vec<(&str, bool)> = l
            .paths
            .iter()
            .map(|(p, r)| (p.to_str().unwrap(), r.write))
            .collect();
        assert_eq!(
            paths,
            [
                ("/dev/tty", true),
                ("/home/u/.config/goose", false),
                ("/home/u/.gitconfig", false),
                ("/home/u/.npm", true),
                ("/proc", false),
            ]
        );
        assert_eq!(l.paths[Path::new("/home/u/.npm")].events, 2);
        assert_eq!(l.tcp_connect.iter().copied().collect::<Vec<_>>(), [443]);
        assert_eq!(l.udp_connect.iter().copied().collect::<Vec<_>>(), [53]);
        assert!(l.tcp_bind.is_empty());
    }

    #[test]
    fn never_grants_secrets_home_or_the_bus() {
        let l = learn(
            &events(
                "      1 a               read  /home/u/.ssh/id_ed25519\n\
                       1 a               read  /home/u/.aws/credentials\n\
                       1 a               read  /home/u/other/.env\n\
                       1 a               read  /home/u/proj/.env\n\
                       1 a               read  /home/u\n\
                       1 a               write /usr/lib/x\n\
                       1 a               connect unix /run/user/1000/bus\n",
            ),
            &allowed(),
        );
        assert!(l.paths.is_empty(), "{:?}", l.paths);
        let seen: Vec<&str> = l.not_granted.keys().map(String::as_str).collect();
        assert_eq!(
            seen,
            [
                "/home/u",
                "/home/u/.aws/credentials",
                "/home/u/.ssh/id_ed25519",
                "/home/u/other/.env",
                "connect unix /run/user/1000/bus",
                "write /usr/lib/x",
            ]
        );
    }

    #[test]
    fn rendered_policy_parses_and_keeps_the_base() {
        let base = Policy::from_toml_str(include_str!("../../policies/claude.toml")).unwrap();
        let l = learn(
            &events(
                "      1 a               write /home/u/.npm/x\n\
                       1 a               connect tcp 1.1.1.1:8080\n\
                       1 a               read  /home/u/.ssh/id_rsa\n",
            ),
            &allowed(),
        );
        let text = render(&base, &l, Path::new("/home/u"), 3);
        let p = Policy::from_toml_str(&text).unwrap();
        assert_eq!(p.name, "claude-learned");
        assert!(p.keep_home && p.system);
        // The base's agent dirs, then the folder it wrote under HOME.
        assert_eq!(
            p.agent_dirs,
            [PathBuf::from("~/.claude"), PathBuf::from("~/.npm")]
        );
        assert_eq!(p.network.tcp_connect, [53, 443, 8080]);
        assert!(text.contains("3 events were lost"));
        assert!(text.contains("#   /home/u/.ssh/id_rsa  (a secret, never granted, 1x)"));
    }
}
