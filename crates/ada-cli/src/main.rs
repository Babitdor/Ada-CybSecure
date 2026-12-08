use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

mod markdown;
mod onboard;
mod tui;

// ── CLI argument structure ─────────────────────────────────────────────────
//
// Nova-Secure is TUI-first: running bare `nova-secure` launches the Nova-Secure workstation
// directly. `setup` and `uninstall` are the only other user-facing
// subcommands — everything else (agent/tools/report/start/build/stop/status/
// logs/workspaces/info) now lives as a slash command inside the TUI chat
// (dispatched by `Session.slash` in ada/src/bridge.py; the screen is src/tui.rs).

#[derive(Parser)]
#[command(name = "nova-secure", version, about = "Nova-Secure — AI security operator")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Choose the LLM provider, endpoint, key and model (writes ./.env)
    Setup,

    /// Remove Nova-Secure's local data directory (~/.ada/)
    Uninstall,
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn find_python() -> &'static str {
    if Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
    {
        "python3"
    } else if Command::new("python")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
    {
        "python"
    } else {
        eprintln!("ERROR: Python not found on PATH. Install Python 3.11+.");
        std::process::exit(1);
    }
}
fn ada_home() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".ada")
}

// ── Subcommand implementations ──────────────────────────────────────────────

fn cmd_tui(setup: bool) -> ExitCode {
    let home = ada_home();
    std::fs::create_dir_all(&home).ok();
    let log = home.join("tui.log");
    match tui::run(find_python(), &log, setup) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e} (Python runtime log: {})", log.display());
            ExitCode::FAILURE
        }
    }
}

fn cmd_uninstall() -> ExitCode {
    use dialoguer::Confirm;

    let home = ada_home();
    if !home.exists() {
        println!("Nothing to remove: {} does not exist.", home.display());
        return ExitCode::SUCCESS;
    }

    let confirmed = Confirm::new()
        .with_prompt(format!("This will permanently remove {} (TUI logs and local state). Engagements and .env are not touched. Continue?", home.display()))
        .default(false)
        .interact();

    match confirmed {
        Ok(true) => {
            if let Err(e) = std::fs::remove_dir_all(&home) {
                eprintln!("ERROR: Failed to remove {}: {e}", home.display());
                return ExitCode::FAILURE;
            }
            println!("Removed {}.", home.display());
        }
        _ => {
            println!("Uninstall cancelled.");
        }
    }

    ExitCode::SUCCESS
}

// ── Entry point ─────────────────────────────────────────────────────────────

fn main() -> ExitCode {
    // Force UTF-8 output on Windows
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/c", "chcp", "65001"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Setup) => cmd_tui(true),
        Some(Commands::Uninstall) => cmd_uninstall(),
        None => cmd_tui(false),
    }
}
