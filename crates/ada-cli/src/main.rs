use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

// ── CLI argument structure ─────────────────────────────────────────────────
//
// Ada is TUI-first: running bare `ada` launches the Sentinel workstation
// directly. `setup` and `uninstall` are the only other user-facing
// subcommands — everything else (agent/tools/report/start/build/stop/status/
// logs/workspaces/info) now lives as a slash command inside the TUI chat
// (see ada/src/tui/app.py `SentinelApp._slash`).

#[derive(Parser)]
#[command(name = "ada", version, about = "ADA — AI Security Operator")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Interactive credential configuration wizard
    Setup,

    /// Remove all ADA data (~/.ada/)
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

fn run_python_script(module: &str, args: &[&str]) -> ExitCode {
    let python = find_python();
    let status = Command::new(python)
        .arg("-m")
        .arg(module)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    match status {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("ERROR: Failed to run Python: {e}");
            ExitCode::FAILURE
        }
    }
}

fn ada_home() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".ada")
}

// ── Subcommand implementations ──────────────────────────────────────────────

fn cmd_tui() -> ExitCode {
    println!(
        r#"
  █████╗ ██████╗  █████╗
 ██╔══██╗██╔══██╗██╔══██╗
 ███████║██║  ██║███████║
 ██╔══██║██║  ██║██╔══██║
 ██║  ██║██████╔╝██║  ██║
 ╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝

 AI Security Operator
 Defensive Security Only
"#
    );
    run_python_script("ada.src.tui.app", &[])
}

fn cmd_setup() -> ExitCode {
    use dialoguer::{Input, Password, Select};

    let home = ada_home();
    std::fs::create_dir_all(&home).ok();

    println!("ADA Setup — Credential Configuration");
    println!();

    let providers = &["Anthropic (Claude Direct)", "Custom Base URL", "AWS Bedrock", "Google Vertex AI"];
    let selection = Select::new()
        .with_prompt("Select your AI provider")
        .items(providers)
        .default(0)
        .interact();

    match selection {
        Ok(0) => {
            // Anthropic
            let auth_methods = &["API Key", "OAuth Token"];
            let auth_sel = Select::new()
                .with_prompt("Authentication method")
                .items(auth_methods)
                .default(0)
                .interact()
                .unwrap_or(0);

            let key = if auth_sel == 0 {
                Password::new()
                    .with_prompt("Enter your Anthropic API key")
                    .interact()
            } else {
                Password::new()
                    .with_prompt("Enter your OAuth token")
                    .interact()
            };

            if let Ok(k) = key {
                let config = format!(
                    "[anthropic]\napi_key = \"{k}\"\n"
                );
                std::fs::write(home.join("config.toml"), &config).ok();
                println!("Configuration saved to {}", home.join("config.toml").display());
            }
        }
        Ok(1) => {
            // Custom Base URL
            let url: String = Input::new()
                .with_prompt("Enter the base URL")
                .interact_text()
                .unwrap_or_default();
            let key: String = Password::new()
                .with_prompt("Enter your API key (or leave blank)")
                .interact()
                .unwrap_or_default();

            let config = format!(
                "[custom_base_url]\nbase_url = \"{url}\"\napi_key = \"{key}\"\n"
            );
            std::fs::write(home.join("config.toml"), &config).ok();
            println!("Configuration saved to {}", home.join("config.toml").display());
        }
        Ok(2) => {
            // Bedrock
            let region: String = Input::new()
                .with_prompt("AWS region")
                .default("us-east-1".into())
                .interact_text()
                .unwrap_or_default();
            let access_key: String = Input::new()
                .with_prompt("AWS access key ID")
                .interact_text()
                .unwrap_or_default();
            let secret_key: String = Password::new()
                .with_prompt("AWS secret access key")
                .interact()
                .unwrap_or_default();

            let config = format!(
                "[bedrock]\nregion = \"{region}\"\naccess_key_id = \"{access_key}\"\nsecret_access_key = \"{secret_key}\"\n"
            );
            std::fs::write(home.join("config.toml"), &config).ok();
            println!("Configuration saved to {}", home.join("config.toml").display());
        }
        Ok(3) => {
            // Vertex AI
            let project: String = Input::new()
                .with_prompt("GCP project ID")
                .interact_text()
                .unwrap_or_default();
            let region: String = Input::new()
                .with_prompt("GCP region")
                .default("us-central1".into())
                .interact_text()
                .unwrap_or_default();

            let config = format!(
                "[vertex]\nproject_id = \"{project}\"\nregion = \"{region}\"\n"
            );
            std::fs::write(home.join("config.toml"), &config).ok();
            println!("Configuration saved to {}", home.join("config.toml").display());
            println!("NOTE: You also need to set GOOGLE_APPLICATION_CREDENTIALS env var.");
        }
        _ => {
            println!("Setup cancelled.");
        }
    }

    ExitCode::SUCCESS
}

fn cmd_uninstall() -> ExitCode {
    use dialoguer::Confirm;

    let home = ada_home();
    if !home.exists() {
        println!("Nothing to remove. ADA is not configured on this machine.");
        return ExitCode::SUCCESS;
    }

    let confirmed = Confirm::new()
        .with_prompt("This will permanently remove all past scan data, saved configurations, and API keys. Continue?")
        .default(false)
        .interact();

    match confirmed {
        Ok(true) => {
            if let Err(e) = std::fs::remove_dir_all(&home) {
                eprintln!("ERROR: Failed to remove {}: {e}", home.display());
                return ExitCode::FAILURE;
            }
            println!("All ADA data has been removed.");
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
        Some(Commands::Setup) => cmd_setup(),
        Some(Commands::Uninstall) => cmd_uninstall(),
        None => cmd_tui(),
    }
}
