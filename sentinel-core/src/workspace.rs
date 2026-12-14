// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! The agent workspace: the one folder a guarded agent may write to.
//!
//! The workspace gets a private `tmp/`, and the guarded program's HOME, TMPDIR
//! and XDG folders point inside it. That redirect only keeps well-behaved tools
//! working; the real wall is Landlock, which never grants /tmp or /dev/shm.

use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// A workspace that exists, is a real folder and belongs to us.
#[derive(Debug, Clone)]
pub struct Workspace {
    /// The workspace folder, absolute, symlinks resolved.
    pub root: PathBuf,
    /// The private temp folder, `<root>/tmp`.
    pub tmp: PathBuf,
}

/// Replace a leading `~` with $HOME, so policies can say `~/agent-workspace`.
pub fn expand_home(path: &Path) -> Result<PathBuf> {
    let Ok(rest) = path.strip_prefix("~") else {
        return Ok(path.to_path_buf());
    };
    let home = std::env::var_os("HOME").context("the path starts with ~ but HOME is not set")?;
    Ok(PathBuf::from(home).join(rest))
}

/// Default workspace when the policy and the command line name none.
pub fn default_workspace() -> PathBuf {
    if crate::policy::is_zainium() {
        PathBuf::from("/overlayer/agents/workspace")
    } else {
        PathBuf::from("~/agent-workspace")
    }
}

impl Workspace {
    /// Create the workspace and its `tmp/` if needed (mode 0700) and check
    /// both are real folders owned by this user. Never follows a symlink at
    /// the workspace or at its tmp.
    pub fn prepare(path: &Path) -> Result<Self> {
        let path = expand_home(path)?;
        make_private_dir(&path)?;
        let root = std::fs::canonicalize(&path)
            .with_context(|| format!("cannot resolve workspace {}", path.display()))?;
        let tmp = root.join("tmp");
        make_private_dir(&tmp)?;
        Ok(Self { root, tmp })
    }

    /// Environment for the guarded program: everything that says where to
    /// write points inside the workspace, overriding what was inherited.
    pub fn env(&self) -> Vec<(&'static str, PathBuf)> {
        let r = &self.root;
        vec![
            ("HOME", r.clone()),
            ("TMPDIR", self.tmp.clone()),
            ("TMP", self.tmp.clone()),
            ("TEMP", self.tmp.clone()),
            ("TEMPDIR", self.tmp.clone()),
            ("XDG_CACHE_HOME", r.join(".cache")),
            ("XDG_CONFIG_HOME", r.join(".config")),
            ("XDG_DATA_HOME", r.join(".local/share")),
            ("XDG_STATE_HOME", r.join(".local/state")),
        ]
    }
}

/// Make `dir` (0700) if missing; refuse it if it is a symlink, not a folder,
/// or owned by someone else. Tighten it to 0700 if it is looser.
fn make_private_dir(dir: &Path) -> Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| {
                format!(
                    "cannot create workspace folder {} (on Zainium, /overlayer/agents \
                     belongs to root: create it once with elevate, or pass --workspace)",
                    dir.display()
                )
            })?;
    }

    // symlink_metadata does not follow a symlink, so a planted link is caught.
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("cannot inspect {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "{} is a symlink; refusing to use it as a workspace",
            dir.display()
        );
    }
    if !meta.is_dir() {
        bail!("{} exists and is not a folder", dir.display());
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if meta.uid() != me {
        bail!(
            "{} belongs to uid {}, not to you (uid {me})",
            dir.display(),
            meta.uid()
        );
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot make {} private", dir.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_is_expanded() {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        assert_eq!(expand_home(Path::new("~/ws")).unwrap(), home.join("ws"));
        assert_eq!(
            expand_home(Path::new("/abs")).unwrap(),
            PathBuf::from("/abs")
        );
    }

    #[test]
    fn prepare_makes_private_dirs_and_refuses_symlinks() {
        let base = std::env::temp_dir().join(format!("zs-ws-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let ws = Workspace::prepare(&base.join("ws")).unwrap();
        let mode = std::fs::metadata(&ws.tmp).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(ws.env().contains(&("TMPDIR", ws.tmp.clone())));

        std::os::unix::fs::symlink("/etc", base.join("link")).unwrap();
        assert!(Workspace::prepare(&base.join("link")).is_err());

        std::fs::remove_dir_all(&base).unwrap();
    }
}
