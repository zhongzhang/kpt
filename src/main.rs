use std::io::IsTerminal;

use clap::Parser;

fn main() {
    let warnings = kpt::harden::apply();
    for w in &warnings {
        eprintln!("kpt: warning: {w}");
    }
    let cli = kpt::cli::Cli::parse();
    match kpt::cli::run(cli) {
        Ok(code) => {
            kpt::clipboard::clear_now();
            std::process::exit(code);
        }
        Err(e) => {
            kpt::clipboard::clear_now();
            let code = e.exit_code();
            if code != 0 {
                let tty = std::io::stderr().is_terminal();
                eprintln!("kpt: {}", kpt::cli::term_safe_line(&e.to_string(), tty));
            }
            std::process::exit(code);
        }
    }
}
