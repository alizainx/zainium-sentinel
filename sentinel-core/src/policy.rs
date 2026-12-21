// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! The policy file: which paths a guarded program may read, and which it may write.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// One policy, as read from a TOML file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// A short name, printed when the policy is applied.
    pub name: String,

    /// Paths the program may read and execute, but not change.
    #[serde(default)]
    pub read_only_paths: Vec<PathBuf>,

    /// Paths the program may read, execute, create, change and delete.
    #[serde(default)]
    pub read_write_paths: Vec<PathBuf>,

    /// Read-only access to this system's programs and libraries, so one
    /// policy works everywhere: see [`system_paths`].
    #[serde(default)]
    pub system: bool,

    /// Optional agent workspace: created if missing, writable, and the
    /// guarded program's HOME and TMPDIR point inside it. `~/` is allowed.
    #[serde(default)]
    pub workspace: Option<PathBuf>,

    /// Agent only: keep the real HOME, so the agent finds its login and
    /// settings where it always does. The workspace is then an existing
    /// project folder (`.` is the folder zsentinel starts in), and TMPDIR is
    /// ~/.cache/zsentinel/tmp/<name>. Nothing else in HOME is granted.
    #[serde(default)]
    pub keep_home: bool,

    /// The agent's own folders, such as ~/.claude: read-write, and created
    /// (mode 0700) if missing, so a first run can make them.
    #[serde(default)]
    pub agent_dirs: Vec<PathBuf>,

    /// Ports the program may use. Everything else is denied.
    #[serde(default)]
    pub network: Network,

    /// Extra environment variables passed through to the program, on top of
    /// the built-in allowlist (PATH, TERM, LANG, ...). Everything else is dropped.
    #[serde(default)]
    pub env_allow: Vec<String>,
}

/// The `[network]` table. An empty table, or none, means no network at all.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// TCP ports the program may connect to.
    #[serde(default)]
    pub tcp_connect: Vec<u16>,
    /// TCP ports the program may listen on.
    #[serde(default)]
    pub tcp_bind: Vec<u16>,
    /// UDP ports the program may send to (53 for DNS). Needs Linux 7.2 to be
    /// limited to these ports; without any, UDP sockets are refused outright.
    #[serde(default)]
    pub udp_connect: Vec<u16>,
}

impl Policy {
    /// Agent mode: the policy names a workspace.
    pub fn is_agent(&self) -> bool {
        self.workspace.is_some()
    }
}

impl Policy {
    /// Parse a policy from TOML text and check it makes sense.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let policy: Policy = toml::from_str(text).context("the policy is not valid")?;
        policy.validate()?;
        Ok(policy)
    }

    /// Read a policy file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read policy file {}", path.display()))?;
        Self::from_toml_str(&text).with_context(|| format!("in policy file {}", path.display()))
    }

    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            bail!("`name` must not be empty");
        }
        if self.read_only_paths.is_empty()
            && self.read_write_paths.is_empty()
            && self.agent_dirs.is_empty()
            && self.workspace.is_none()
            && !self.system
        {
            bail!("the policy allows no paths at all, so no program could even start");
        }
        if self.keep_home {
            if self.workspace.is_none() {
                bail!("`keep_home` needs a `workspace`, the project the agent may change");
            }
            // The name becomes a folder name under ~/.cache/zsentinel/tmp.
            let ok = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
            if !self.name.chars().all(ok) || self.name.starts_with('.') {
                bail!("with `keep_home` the name may use only letters, digits, '.', '_' and '-'");
            }
        }
        Ok(())
    }
}

/// Where policies are looked up by name: your own in ~/.config first, then
/// the ones `just install` puts in ~/.local/share (the XDG variables move
/// both, as usual), then on Zainium OS the ones in the base system.
pub fn policy_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = |var: &str, default: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home.as_ref().map(|h| h.join(default)))
            .map(|d| d.join("zsentinel/policies"))
    };
    let base = is_zainium().then(|| PathBuf::from(ZAINIUM_POLICIES));
    [
        xdg("XDG_CONFIG_HOME", ".config"),
        xdg("XDG_DATA_HOME", ".local/share"),
        base,
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Where the Zainium base system keeps zsentinel's policies.
const ZAINIUM_POLICIES: &str = "/overlayer/syshub/etc/zsentinel/policies";

/// The file for `-p`. A path that exists, or anything with a `/` in it, is
/// used as given. A bare name such as `ai-agent` or `ai-agent.toml` is looked
/// up in `dirs`.
pub fn find_policy(arg: &Path, dirs: &[PathBuf]) -> Result<PathBuf> {
    if arg.exists() || arg.components().count() != 1 {
        return Ok(arg.to_path_buf());
    }
    find_installed_policy(arg, dirs)
}

/// The policy called `name` (with or without `.toml`) in `dirs`, the first
/// folder that has one. The current folder is not looked at.
pub fn find_installed_policy(name: &Path, dirs: &[PathBuf]) -> Result<PathBuf> {
    let mut files = vec![name.to_path_buf()];
    if name.extension().is_none() {
        files.push(name.with_extension("toml"));
    }
    for dir in dirs {
        for file in &files {
            let path = dir.join(file);
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    let looked: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
    bail!("no policy {} in {}", name.display(), looked.join(", "))
}

/// What `system = true` grants read-only: the programs, libraries and
/// system config of this machine. Folders that don't exist are left out.
pub fn system_paths() -> Vec<PathBuf> {
    let dirs: &[&str] = if is_zainium() {
        &["/overlayer/syshub", "/overlayer/zexlib/union"]
    } else {
        &["/usr", "/lib", "/lib64", "/bin", "/etc", "/opt"]
    };
    dirs.iter()
        .map(PathBuf::from)
        .filter(|d| d.exists())
        .collect()
}

/// True on Zainium OS, where the whole system lives under /overlayer/syshub
/// and there is no /usr, /bin or /lib at the root.
pub fn is_zainium() -> bool {
    Path::new("/overlayer/syshub").is_dir()
}

/// The starter policy that fits this machine.
pub fn starter_policy() -> &'static str {
    if is_zainium() {
        STARTER_POLICY_ZAINIUM
    } else {
        STARTER_POLICY_LINUX
    }
}

/// An agent policy for this machine: the only writable place is `workspace`
/// (plus /dev/null and /dev/tty). No /tmp and no /dev/shm on purpose.
pub fn agent_policy(workspace: &Path) -> String {
    let base = if is_zainium() {
        "    \"/overlayer/syshub\",        # the system: programs, libraries, musl loader, /etc\n    \"/overlayer/zexlib/union\",  # software installed with zex, and glibc\n"
    } else {
        "    \"/usr\",\n    \"/lib\",\n    \"/lib64\",\n    \"/bin\",\n    \"/etc\",\n    \"/opt\",\n"
    };
    // A TOML string value, quoted and escaped.
    let ws = toml::Value::String(workspace.to_string_lossy().into_owned());
    format!(
        r#"# zsentinel policy (AI agent)
#
# The agent may write only its workspace. /tmp and /dev/shm are not granted:
# zsentinel points HOME and TMPDIR inside the workspace instead.
#
#   zsentinel run -p this-file.toml -- <agent command>

name = "ai-agent"

# The one writable folder. Created (mode 0700) if missing.
workspace = {ws}

# Read and execute, never change.
read_only_paths = [
{base}    "/proc",
    "/dev/urandom",
]

# Read and write. Nothing shared like /tmp.
read_write_paths = [
    "/dev/null",
    "/dev/tty",
]

# Ports only, not hosts: 443 lets the agent reach any HTTPS server, and DNS
# (port 53) can carry data out. Remove what your agent does not need.
[network]
tcp_connect = [443, 53]    # 53: DNS answers too big for UDP come over TCP
udp_connect = [53]
"#
    )
}

/// Starter policy for Zainium OS (Dualayer Hierarchy Standard layout).
pub const STARTER_POLICY_ZAINIUM: &str = r#"# zsentinel policy (Zainium OS)
#
# Run a program with:
#   zsentinel run -p this-file.toml -- <program> [args...]
#
# Everything not listed here is off limits. Relative paths are taken from the
# directory you run zsentinel in. Paths that do not exist are skipped.

name = "starter"

# Read and execute, never change.
read_only_paths = [
    "/overlayer/syshub",        # the system: programs, libraries, musl loader, /etc
    "/overlayer/zexlib/union",  # software installed with zex, and glibc
    "/proc",
    "/dev/urandom",
    "./",
]

# Read, execute, create, change and delete.
read_write_paths = [
    "/tmp",
    "/dev/null",
]
"#;

/// Starter policy for other Linux distributions (FHS layout).
pub const STARTER_POLICY_LINUX: &str = r#"# zsentinel policy (Linux)
#
# Run a program with:
#   zsentinel run -p this-file.toml -- <program> [args...]
#
# Everything not listed here is off limits. Relative paths are taken from the
# directory you run zsentinel in. Paths that do not exist are skipped.

name = "starter"

# Read and execute, never change.
read_only_paths = [
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/etc",
    "/proc",
    "/dev/urandom",
    "./",
]

# Read, execute, create, change and delete.
read_write_paths = [
    "/tmp",
    "/dev/null",
]
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_policies_by_name() {
        let tmp = std::env::temp_dir().join(format!("zs-find-{}", std::process::id()));
        let (mine, shipped) = (tmp.join("config"), tmp.join("share"));
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&shipped).unwrap();
        std::fs::write(shipped.join("build.toml"), "").unwrap();
        std::fs::write(shipped.join("agent.toml"), "").unwrap();
        std::fs::write(mine.join("agent.toml"), "").unwrap();
        let dirs = [mine.clone(), shipped.clone()];

        let found = |arg: &str| find_policy(Path::new(arg), &dirs);
        assert_eq!(found("build").unwrap(), shipped.join("build.toml"));
        assert_eq!(found("build.toml").unwrap(), shipped.join("build.toml"));
        // Your own copy wins over the installed one.
        assert_eq!(found("agent").unwrap(), mine.join("agent.toml"));
        // A path is never looked up elsewhere.
        assert_eq!(found("./build").unwrap(), PathBuf::from("./build"));
        let err = found("nope").unwrap_err().to_string();
        assert!(
            err.contains("no policy nope") && err.contains("config"),
            "{err}"
        );

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn starter_policies_parse() {
        for text in [STARTER_POLICY_ZAINIUM, STARTER_POLICY_LINUX] {
            let p = Policy::from_toml_str(text).unwrap();
            assert_eq!(p.name, "starter");
            assert!(p.read_write_paths.contains(&PathBuf::from("/tmp")));
        }
    }

    /// Every policy in policies/, with its file name.
    fn shipped() -> Vec<(String, Policy)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies");
        let mut out: Vec<(String, Policy)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "toml"))
            .map(|p| (p.display().to_string(), Policy::load(&p).unwrap()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn shipped_policies_parse() {
        assert!(shipped().len() >= 13);
    }

    #[test]
    fn agent_policy_has_workspace_and_no_tmp() {
        let p = Policy::from_toml_str(&agent_policy(Path::new("/w/a \"b\""))).unwrap();
        assert_eq!(p.workspace, Some(PathBuf::from("/w/a \"b\"")));
        assert!(!p.read_write_paths.contains(&PathBuf::from("/tmp")));
    }

    #[test]
    fn network_table_parses_and_defaults_to_nothing() {
        let p = Policy::from_toml_str(
            "name = \"x\"\nread_only_paths = [\"/usr\"]\n[network]\ntcp_connect = [443]\n",
        )
        .unwrap();
        assert_eq!(p.network.tcp_connect, vec![443]);
        assert!(p.network.udp_connect.is_empty());

        let bare = Policy::from_toml_str(STARTER_POLICY_LINUX).unwrap();
        assert!(bare.network.tcp_connect.is_empty() && bare.network.tcp_bind.is_empty());
    }

    #[test]
    fn shipped_agent_policies_do_not_grant_shared_tmp() {
        for (file, p) in shipped().into_iter().filter(|(_, p)| p.is_agent()) {
            for shared in ["/tmp", "/dev/shm"] {
                assert!(
                    !p.read_write_paths.contains(&PathBuf::from(shared)),
                    "{file}"
                );
            }
        }
    }

    #[test]
    fn misspelled_key_is_an_error() {
        let text = "name = \"x\"\nread_only_paths = [\"/usr\"]\nreadwrite_paths = [\"/tmp\"]\n";
        assert!(Policy::from_toml_str(text).is_err());
    }

    #[test]
    fn keep_home_needs_a_workspace_and_a_plain_name() {
        let ok = "name = \"a-1.b\"\nsystem = true\nworkspace = \".\"\nkeep_home = true\n";
        assert!(Policy::from_toml_str(ok).is_ok());
        assert!(Policy::from_toml_str("name = \"a\"\nsystem = true\nkeep_home = true\n").is_err());
        let slash = "name = \"../x\"\nworkspace = \".\"\nkeep_home = true\n";
        assert!(Policy::from_toml_str(slash).is_err());
    }

    #[test]
    fn system_paths_exist() {
        let paths = system_paths();
        assert!(!paths.is_empty());
        assert!(paths.iter().all(|p| p.is_dir()));
    }

    #[test]
    fn policy_with_no_paths_is_an_error() {
        assert!(Policy::from_toml_str("name = \"x\"\n").is_err());
    }
}
