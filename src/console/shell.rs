// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Thin wrappers around `std::process::Command`, mirroring console/shell.py.

use std::process::{Command, Stdio};

/// Run a command, inheriting stdio, returning its exit code (or -1 on spawn failure).
#[allow(dead_code)]
pub fn execute(args: &[&str]) -> i32 {
    run(args, false)
}

/// Run a command with stdout/stderr suppressed, returning its exit code.
///
/// Returns 0 only on a clean, zero exit status (matching the Python
/// `returncode == 0` checks used throughout the project).
pub fn execute_suppressed(args: &[&str]) -> i32 {
    run(args, true)
}

fn run(args: &[&str], suppress: bool) -> i32 {
    if args.is_empty() {
        return -1;
    }
    let mut cmd = Command::new(args[0]);
    cmd.args(&args[1..]);
    if suppress {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    match cmd.status() {
        Ok(status) => status.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

/// Run a command and capture its stdout as a UTF-8 string (lossy).
pub fn execute_output(args: &[&str]) -> String {
    if args.is_empty() {
        return String::new();
    }
    match Command::new(args[0]).args(&args[1..]).output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(_) => String::new(),
    }
}
