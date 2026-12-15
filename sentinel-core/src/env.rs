// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! The environment a guarded program gets: an allowlist, nothing else.
//!
//! Tokens and keys often sit in the environment (GITHUB_TOKEN, AWS_*, API
//! keys), as do addresses of outside services (DBUS_SESSION_BUS_ADDRESS,
//! SSH_AUTH_SOCK, XDG_RUNTIME_DIR). None of that is passed on unless the
//! policy names it in `env_allow`.

use std::ffi::OsString;

/// Passed through when set.
const ALLOWED: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "LANG",
    "LANGUAGE",
    "TZ",
];

/// Zainium OS preloads this into every program so classic paths like
/// /usr/bin/env keep working. It lives in the read-only base, so it is kept,
/// but only with exactly this value.
pub const ZAINIUM_RESOLVER: &str = "/overlayer/syshub/lib/libsys_resolver.so";

/// The variables from `vars` that may reach the guarded program.
pub fn filter_env<I>(vars: I, extra: &[String]) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    vars.into_iter()
        .filter(|(key, value)| {
            let Some(key) = key.to_str() else {
                return false;
            };
            ALLOWED.contains(&key)
                || key.starts_with("LC_")
                || extra.iter().any(|e| e == key)
                || (key == "LD_PRELOAD" && value == ZAINIUM_RESOLVER)
        })
        .collect()
}

/// `filter_env` applied to this process's environment.
pub fn allowed_env(extra: &[String]) -> Vec<(OsString, OsString)> {
    filter_env(std::env::vars_os(), extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(k: &str, v: &str) -> (OsString, OsString) {
        (k.into(), v.into())
    }

    #[test]
    fn keeps_the_allowlist_and_drops_the_rest() {
        let vars = vec![
            kv("PATH", "/bin"),
            kv("LC_ALL", "C"),
            kv("OPENAI_API_KEY", "sk-x"),
            kv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            kv("SSH_AUTH_SOCK", "/run/user/1000/ssh"),
            kv("CARGO_HOME", "/c"),
            kv("LD_PRELOAD", ZAINIUM_RESOLVER),
        ];
        let kept: Vec<String> = filter_env(vars, &["CARGO_HOME".to_string()])
            .into_iter()
            .map(|(k, _)| k.into_string().unwrap())
            .collect();
        assert_eq!(kept, ["PATH", "LC_ALL", "CARGO_HOME", "LD_PRELOAD"]);
    }

    #[test]
    fn foreign_preload_is_dropped() {
        let out = filter_env(vec![kv("LD_PRELOAD", "/tmp/evil.so")], &[]);
        assert!(out.is_empty());
    }
}
