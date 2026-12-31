// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Console output helpers. Replaces the `rich`-based IO class from the Python
// project with equivalent ANSI coloring via the `colored` crate.

use colored::Colorize;

/// Wrap text in the "light yellow" accent used for identifiers/values.
pub fn lightyellow(text: impl AsRef<str>) -> String {
    text.as_ref().bright_yellow().to_string()
}

/// Bold light-blue accent (used for "OK" and limit status).
pub fn bold_lightblue(text: impl AsRef<str>) -> String {
    text.as_ref().bright_blue().bold().to_string()
}

/// Bold light-red accent (used for "blocked"/"limited").
pub fn bold_lightred(text: impl AsRef<str>) -> String {
    text.as_ref().bright_red().bold().to_string()
}

/// Bright-white emphasis (used for table headers).
#[allow(dead_code)]
pub fn bold_light(text: impl AsRef<str>) -> String {
    text.as_ref().bright_white().to_string()
}

/// Print a line (equivalent to `IO.print`).
pub fn print_line(text: impl AsRef<str>) {
    println!("{}", text.as_ref());
}

/// Print without a trailing newline.
pub fn print_inline(text: impl AsRef<str>) {
    use std::io::Write;
    print!("{}", text.as_ref());
    let _ = std::io::stdout().flush();
}

/// Print an empty line.
pub fn newline() {
    println!();
}

/// Success status message: `[  OK  ]  <text>`.
pub fn ok(text: impl AsRef<str>) {
    println!("[{}]  {}", "  OK  ".bright_blue().bold(), text.as_ref());
}

/// Error status message: `[ERROR!]  <text>`.
pub fn error(text: impl AsRef<str>) {
    println!("[{}]  {}", "ERROR!".bright_red().bold(), text.as_ref());
}
