use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

// ── CLI argument structure ─────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "ada", version, about = "ADA — AI Security Operator")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Target web application URL (positional, for pipeline mode)
    #[arg(short = 'u', long = "url")]
    url: Option<String>,

    /// Path to the cloned repository (positional, for pipeline mode)
    #[arg(short = 'r', long = "repo")]
    repo: Option<String>,

    /// Output directory for results
    #[arg(short = 'o', long = "output")]
    output: Option<String>,

    /// Path to YAML configuration file
    #[arg(short = 'c', long = "config")]
    config: Option<String>,

    /// Named workspace for resume
    #[arg(short = 'w', long = "workspace")]
    workspace: Option<String>,

    /// Pipeline testing mode (fast retries)
    #[arg(long = "testing")]
    testing: bool,

    /// Preserve worker container after exit
    #[arg(long = "debug")]
    debug: bool,

    /// Override LLM model
    #[arg(long = "model")]
    model: Option<String>,

    /// Override prompt template directory
    #[arg(long = "prompt-dir")]
    prompt_dir: Option<String>,

    /// Enable streaming output
    #[arg(long = "stream")]
    stream: bool,

    /// API key for LLM provider
    #[arg(long = "api-key")]
    api_key: Option<String>,

    /// Override workflow ID (for audit correlation)
    #[arg(long = "workflow-id")]
    workflow_id: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the Sentinel workstation (TUI)
    Tui,

    /// Run a single specialist agent
    Agent {
        /// Agent name (use --list to see available)
        name: Option<String>,

        /// List available standalone agents
        #[arg(long)]
        list: bool,

        /// Target (domain / URL / host)
        #[arg(short = 't', long = "target")]
        target: Option<String>,

        /// Workspace directory
        #[arg(short = 'w', long = "workspace", default_value = "./engagement")]
        workspace: String,

        /// Override LLM model
        #[arg(long = "model")]
        model: Option<String>,

        /// Target ASN (reconnaissance)
        #[arg(long = "asn", default_value = "")]
        asn: String,

        /// Target CIDR (reconnaissance)
        #[arg(long = "cidr", default_value = "")]
        cidr: String,

        /// Additional in-scope domain (repeatable)
        #[arg(long = "scope-domain")]
        scope_domain: Vec<String>,

        /// Additional in-scope CIDR (repeatable)
        #[arg(long = "scope-cidr")]
        scope_cidr: Vec<String>,

        /// Disable scope enforcement
        #[arg(long = "scope-all")]
        scope_all: bool,
    },

    /// Report tool / intelligence / cache health
    Tools {
        /// Subcommand (default: doctor)
        sub: Option<String>,
    },

    /// Render a report from engagement findings
    Report {
        /// Engagement name
        #[arg(short = 'e', long = "engagement", required = true)]
        engagement: String,

        /// Report type (technical|executive|scorecard)
        #[arg(short = 't', long = "type", default_value = "technical")]
        report_type: String,

        /// Output format (md|csv|pdf)
        #[arg(short = 'f', long = "format", default_value = "md")]
        format: String,

        /// Model name to stamp in the report
        #[arg(long = "model")]
        model: Option<String>,

        /// Push to DefectDojo
        #[arg(long = "push")]
        push: Option<String>,

        /// DefectDojo base URL
        #[arg(long = "url")]
        dd_url: Option<String>,

        /// DefectDojo API token
        #[arg(long = "dd-api-key")]
        dd_api_key: Option<String>,

        /// DefectDojo engagement id
        #[arg(long = "dd-engagement-id")]
        dd_engagement_id: Option<u32>,
    },

    /// Build the worker Docker image
    Build {
        /// Disable Docker cache
        #[arg(long = "no-cache")]
        no_cache: bool,
    },

    /// Start a pentest scan
    Start {
        /// Target URL (required)
        #[arg(short = 'u', long = "url", required = true)]
        url: String,

        /// Repository path (required)
        #[arg(short = 'r', long = "repo", required = true)]
        repo: String,

        /// Configuration file (YAML)
        #[arg(short = 'c', long = "config")]
        config: Option<String>,

        /// Output directory
        #[arg(short = 'o', long = "output")]
        output: Option<String>,

        /// Named workspace
        #[arg(short = 'w', long = "workspace")]
        workspace: Option<String>,

        /// Pipeline testing mode
        #[arg(long = "pipeline-testing")]
        pipeline_testing: bool,

        /// Preserve worker container after exit
        #[arg(long = "debug")]
        debug: bool,
    },

    /// Stop all containers
    Stop {
        /// Also remove Temporal data
        #[arg(long = "clean")]
        clean: bool,
    },

    /// Show running workers and Temporal health
    Status,

    /// Tail a workspace's workflow log
    Logs {
        /// Workspace ID
        workspace_id: String,
    },

    /// List all workspaces
    Workspaces,

    /// Interactive credential configuration wizard
    Setup,

    /// Remove all ADA data (~/.ada/)
    Uninstall,

    /// Show splash screen
    Info,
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

fn check_docker() {
    if Command::new("docker")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("ERROR: Docker not found on PATH. Install Docker first.");
        std::process::exit(1);
    }
}

fn run_python(args: &[&str]) -> ExitCode {
    let python = find_python();
    let status = Command::new(python)
        .arg("-m")
        .arg("ada.src.main")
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

fn run_docker(args: &[&str]) -> ExitCode {
    check_docker();
    let status = Command::new("docker")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    match status {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("ERROR: Docker command failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_compose(args: &[&str]) -> ExitCode {
    check_docker();
    let status = Command::new("docker")
        .arg("compose")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    match status {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("ERROR: docker compose failed: {e}");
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
    run_python_script("ada.src.tui.app", &[])
}

fn cmd_agent(name: Option<String>, list: bool, target: Option<String>, workspace: &str,
             model: Option<&str>, asn: &str, cidr: &str, scope_domain: &[String],
             scope_cidr: &[String], scope_all: bool) -> ExitCode
{
    let mut args = vec!["agent"];

    if list {
        args.push("--list");
    }

    if let Some(ref n) = name {
        args.push(n);
    }

    if let Some(ref t) = target {
        args.push("--target");
        args.push(t);
    }

    args.push("--workspace");
    args.push(workspace);

    if let Some(m) = model {
        args.push("--model");
        args.push(m);
    }

    if !asn.is_empty() {
        args.push("--asn");
        args.push(asn);
    }

    if !cidr.is_empty() {
        args.push("--cidr");
        args.push(cidr);
    }

    for d in scope_domain {
        args.push("--scope-domain");
        args.push(d);
    }

    for c in scope_cidr {
        args.push("--scope-cidr");
        args.push(c);
    }

    if scope_all {
        args.push("--scope-all");
    }

    run_python(&args)
}

fn cmd_tools(sub: Option<String>) -> ExitCode {
    let sub = sub.unwrap_or_else(|| "doctor".to_string());
    run_python(&["tools", &sub])
}

fn cmd_report(engagement: &str, report_type: &str, format: &str, model: Option<&str>,
              push: Option<&str>, dd_url: Option<&str>, dd_api_key: Option<&str>,
              dd_engagement_id: Option<u32>) -> ExitCode
{
    let id_str = dd_engagement_id.map(|id| id.to_string());
    let mut args: Vec<&str> = vec!["report", "--engagement", engagement, "--type", report_type, "--format", format];

    if let Some(m) = model {
        args.push("--model");
        args.push(m);
    }

    if let Some(p) = push {
        args.push("--push");
        args.push(p);
    }

    if let Some(u) = dd_url {
        args.push("--url");
        args.push(u);
    }

    if let Some(k) = dd_api_key {
        args.push("--dd-api-key");
        args.push(k);
    }

    if let Some(ref id) = id_str {
        args.push("--dd-engagement-id");
        args.push(id);
    }

    run_python(&args)
}

fn cmd_build(no_cache: bool) -> ExitCode {
    let mut args = vec!["build"];
    if no_cache {
        args.push("--no-cache");
    }
    // Build the toolbox image
    let mut build_args = vec![
        "build",
        "-f", "infra/toolbox.Dockerfile",
        "-t", "ada-toolbox:latest",
        ".",
    ];
    if no_cache {
        build_args.push("--no-cache");
    }
    run_docker(&build_args)
}

fn cmd_start(url: &str, repo: &str, config: Option<&str>, output: Option<&str>,
             workspace: Option<&str>, pipeline_testing: bool, debug: bool) -> ExitCode
{
    // Resolve repo path
    let repo_path = std::path::absolute(repo).unwrap_or_else(|_| PathBuf::from(repo));

    // Create workspace directory
    let workspaces_dir = ada_home().join("workspaces");
    let ws_name = workspace.map(|w| w.to_string()).unwrap_or_else(|| {
        let hostname = url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("target");
        format!("{}_{}", hostname, std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0))
    });
    let workspace_path = workspaces_dir.join(&ws_name);
    std::fs::create_dir_all(&workspace_path).ok();
    std::fs::create_dir_all(workspace_path.join("deliverables")).ok();
    std::fs::create_dir_all(workspace_path.join("scratchpad")).ok();

    // Build args for Python pipeline
    let repo_str = repo_path.to_string_lossy().to_string();
    let mut py_args = vec![
        "--url", url,
        "--repo", &repo_str,
        "--workspace", &ws_name,
    ];

    if let Some(c) = config {
        py_args.push("--config");
        py_args.push(c);
    }

    if let Some(o) = output {
        py_args.push("--output");
        py_args.push(o);
    }

    if pipeline_testing {
        py_args.push("--pipeline-testing");
    }

    if debug {
        py_args.push("--debug");
    }

    run_python(&py_args)
}

fn cmd_stop(clean: bool) -> ExitCode {
    let mut args = vec!["compose", "down"];
    if clean {
        args.push("-v");
    }
    run_compose(&args[1..]) // skip "compose" since run_compose adds it
}

fn cmd_status() -> ExitCode {
    // Check Temporal
    let temporal = Command::new("docker")
        .args(["exec", "shannon-temporal", "temporal", "operator", "cluster", "health", "--address", "localhost:7233"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();

    match temporal {
        Ok(o) if o.status.success() => println!("Temporal: running"),
        _ => println!("Temporal: not running"),
    }

    // Check running workers
    let workers = Command::new("docker")
        .args(["ps", "--filter", "name=shannon-worker", "--format", "{{.Names}}"])
        .stdout(Stdio::piped())
        .output();

    match workers {
        Ok(o) => {
            let output = String::from_utf8_lossy(&o.stdout);
            let names: Vec<&str> = output.lines().filter(|l| !l.is_empty()).collect();
            if names.is_empty() {
                println!("Workers: none running");
            } else {
                println!("Workers:");
                for name in &names {
                    println!("  {name}");
                }
            }
        }
        Err(_) => println!("Workers: none running"),
    }

    ExitCode::SUCCESS
}

fn cmd_logs(workspace_id: &str) -> ExitCode {
    let workspaces_dir = ada_home().join("workspaces");

    // Try direct match
    let direct_path = workspaces_dir.join(workspace_id).join("workflow.log");
    let log_path = if direct_path.exists() {
        direct_path
    } else {
        // Try stripping resume/named suffixes
        let mut found = None;
        for suffix in ["_resume_", "_shannon_"] {
            if let Some(base) = workspace_id.split_once(suffix) {
                let alt = workspaces_dir.join(base.0).join("workflow.log");
                if alt.exists() {
                    found = Some(alt);
                    break;
                }
            }
        }
        match found {
            Some(p) => p,
            None => {
                eprintln!("ERROR: Workflow log not found for: {workspace_id}");
                return ExitCode::FAILURE;
            }
        }
    };

    println!("Tailing workflow log: {}", log_path.display());

    // Simple tail: read and follow
    let mut pos = 0u64;
    loop {
        if let Ok(metadata) = std::fs::metadata(&log_path) {
            let size = metadata.len();
            if size > pos {
                if let Ok(content) = std::fs::read_to_string(&log_path) {
                    let new_content = &content[pos as usize..];
                    print!("{new_content}");
                    std::io::Write::flush(&mut std::io::stdout()).ok();
                    pos = size;

                    if content.contains("Workflow COMPLETED") || content.contains("Workflow FAILED") {
                        break;
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }

    ExitCode::SUCCESS
}

fn cmd_workspaces() -> ExitCode {
    let workspaces_dir = ada_home().join("workspaces");
    if !workspaces_dir.exists() {
        println!("No workspaces found.");
        return ExitCode::SUCCESS;
    }

    match std::fs::read_dir(&workspaces_dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            names.sort();
            if names.is_empty() {
                println!("No workspaces found.");
            } else {
                println!("Workspaces:");
                for name in &names {
                    println!("  {name}");
                }
            }
        }
        Err(e) => {
            eprintln!("ERROR: Failed to list workspaces: {e}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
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
            // Stop containers first
            run_compose(&["down"]);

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

fn cmd_info() -> ExitCode {
    let banner = r#"
  █████╗ ██████╗  █████╗
 ██╔══██╗██╔══██╗██╔══██╗
 ███████║██║  ██║███████║
 ██╔══██║██║  ██║██╔══██║
 ██║  ██║██████╔╝██║  ██║
 ╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝

 AI Security Operator
 Defensive Security Only
"#;
    println!("{banner}");
    ExitCode::SUCCESS
}

// ── Pipeline mode (no subcommand, --url + --repo) ───────────────────────────

fn cmd_pipeline(cli: &Cli) -> ExitCode {
    let mut args: Vec<&str> = Vec::new();

    if let Some(ref url) = cli.url {
        args.push("--url");
        args.push(url);
    }
    if let Some(ref repo) = cli.repo {
        args.push("--repo");
        args.push(repo);
    }
    if let Some(ref output) = cli.output {
        args.push("--output");
        args.push(output);
    }
    if let Some(ref config) = cli.config {
        args.push("--config");
        args.push(config);
    }
    if let Some(ref workspace) = cli.workspace {
        args.push("--workspace");
        args.push(workspace);
    }
    if cli.testing {
        args.push("--testing");
    }
    if cli.debug {
        args.push("--debug");
    }
    if let Some(ref model) = cli.model {
        args.push("--model");
        args.push(model);
    }
    if let Some(ref prompt_dir) = cli.prompt_dir {
        args.push("--prompt-dir");
        args.push(prompt_dir);
    }
    if cli.stream {
        args.push("--stream");
    }
    if let Some(ref api_key) = cli.api_key {
        args.push("--api-key");
        args.push(api_key);
    }
    if let Some(ref workflow_id) = cli.workflow_id {
        args.push("--workflow-id");
        args.push(workflow_id);
    }

    run_python(&args)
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
        Some(Commands::Tui) => cmd_tui(),
        Some(Commands::Agent { name, list, target, workspace, model, asn, cidr, scope_domain, scope_cidr, scope_all }) => {
            cmd_agent(name, list, target, &workspace, model.as_deref(), &asn, &cidr, &scope_domain, &scope_cidr, scope_all)
        }
        Some(Commands::Tools { sub }) => cmd_tools(sub),
        Some(Commands::Report { engagement, report_type, format, model, push, dd_url, dd_api_key, dd_engagement_id }) => {
            cmd_report(&engagement, &report_type, &format, model.as_deref(), push.as_deref(), dd_url.as_deref(), dd_api_key.as_deref(), dd_engagement_id)
        }
        Some(Commands::Build { no_cache }) => cmd_build(no_cache),
        Some(Commands::Start { url, repo, config, output, workspace, pipeline_testing, debug }) => {
            cmd_start(&url, &repo, config.as_deref(), output.as_deref(), workspace.as_deref(), pipeline_testing, debug)
        }
        Some(Commands::Stop { clean }) => cmd_stop(clean),
        Some(Commands::Status) => cmd_status(),
        Some(Commands::Logs { workspace_id }) => cmd_logs(&workspace_id),
        Some(Commands::Workspaces) => cmd_workspaces(),
        Some(Commands::Setup) => cmd_setup(),
        Some(Commands::Uninstall) => cmd_uninstall(),
        Some(Commands::Info) => cmd_info(),
        None => {
            // If --url and --repo are provided, run pipeline mode
            if cli.url.is_some() || cli.repo.is_some() {
                cmd_pipeline(&cli)
            } else {
                // Print help
                let _ = Cli::parse_from(&["ada", "--help"]);
                ExitCode::SUCCESS
            }
        }
    }
}