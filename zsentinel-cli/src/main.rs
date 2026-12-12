// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! zsentinel: the command-line tool.

use anyhow::Result;
use clap::Parser;

/// Run a program inside a Landlock sandbox and watch it with eBPF.
#[derive(Parser)]
#[command(name = "zsentinel", version)]
struct Cli {}

fn main() -> Result<()> {
    let _cli = Cli::parse();
    println!("zsentinel: nothing to do yet (run `zsentinel --help`)");
    Ok(())
}
