// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only

use crate::globals::VERSION;
use colored::Colorize;

/// Returns the main ASCII banner, colored for the terminal.
pub fn main_banner() -> String {
    let art = r#"
 ███████╗██╗   ██╗██╗██╗      ██╗      ██╗███╗   ███╗██╗████████╗███████╗██████╗         ██████╗ ███████╗
 ██╔════╝██║   ██║██║██║      ██║      ██║████╗ ████║██║╚══██╔══╝██╔════╝██╔══██╗        ██╔══██╗██╔════╝
 █████╗  ██║   ██║██║██║      ██║      ██║██╔████╔██║██║   ██║   █████╗  ██████╔╝        ██████╔╝███████╗
 ██╔══╝  ╚██╗ ██╔╝██║██║      ██║      ██║██║╚██╔╝██║██║   ██║   ██╔══╝  ██╔══██╗        ██╔══██╗╚════██║
 ███████╗ ╚████╔╝ ██║███████╗ ███████╗ ██║██║ ╚═╝ ██║██║   ██║   ███████╗██║  ██║        ██║  ██║███████║
 ╚══════╝  ╚═══╝  ╚═╝╚══════╝ ╚══════╝ ╚═╝╚═╝     ╚═╝╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝        ╚═╝  ╚═╝╚══════╝"#;

    format!(
        "{}\n                        by Osama Abukmail   ~   Rust Edition\n                                    v{VERSION}\n",
        art.bright_red().bold()
    )
}
