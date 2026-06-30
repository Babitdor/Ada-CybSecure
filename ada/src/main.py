"""Main entry point for the Shannon worker.

Replaces apps/worker/src/temporal/worker.ts

Usage:
    python -m shannon.main --url https://example.com --repo /path/to/repo
    python -m shannon.main --url https://example.com --repo /path/to/repo --config config.yaml
    python -m shannon.main --url https://example.com --repo /path/to/repo --testing
"""

import argparse
import asyncio
import contextlib
import json
import os
import sys
import time
from pathlib import Path

from ada.src.config.parser import distribute_config, parse_config
from ada.src.pipeline import run_pipeline
from ada.src.services.git_manager import deliverables_dir, is_git_repository
from ada.src.types.audit import SessionMetadata


def _load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ."""
    p = Path(path)
    if not p.exists():
        return
    with open(p) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip("\"'")
            if key and key not in os.environ:
                os.environ[key] = val


_load_dotenv()


def parse_cli_args() -> argparse.Namespace:
    """Parse command line arguments.

    Supports two modes:
      1. Named: python -m shannon.main --url https://example.com --repo /path/to/repo
      2. Positional: python -m shannon.main https://example.com /path/to/repo [options...]
         (compatible with existing CLI dispatch from apps/cli/src/docker.ts)

    Mirrors apps/worker/src/temporal/worker.ts → parseCliArgs()
    """
    parser = argparse.ArgumentParser(
        description="Shannon - Autonomous white-box AI pentester",
    )

    # Positional args (compatible with existing docker.ts dispatch)
    parser.add_argument("url_pos", nargs="?", type=str,
                        help="Target web application URL (positional, for TS compat)")
    parser.add_argument("repo_pos", nargs="?", type=str,
                        help="Path to the cloned repository (positional, for TS compat)")

    parser.add_argument("--url", "-u", type=str, help="Target web application URL")
    parser.add_argument("--repo", "-r", type=str, help="Path to the cloned repository")
    parser.add_argument("--output", "-o", type=str, help="Output directory for results")
    parser.add_argument("--config", "-c", type=str, help="Path to YAML configuration file")
    parser.add_argument("--workspace", "-w", type=str, help="Named workspace for resume")
    parser.add_argument("--testing", action="store_true", help="Pipeline testing mode (fast retries)")
    parser.add_argument("--pipeline-testing", action="store_true", dest="testing",
                        help="Pipeline testing mode (alias for --testing, for TS compat)")
    parser.add_argument("--debug", action="store_true", help="Preserve worker container after exit")
    parser.add_argument("--model", type=str, help="Override LLM model")
    parser.add_argument("--prompt-dir", type=str, help="Override prompt template directory")
    parser.add_argument("--stream", action="store_true", help="Enable streaming output")
    parser.add_argument("--api-key", type=str, help="API key for LLM provider")
    parser.add_argument("--workflow-id", type=str, help="Override workflow ID (for audit correlation)")
    parser.add_argument("--task-queue", type=str, help="Ignored (Temporal compat), use --workflow-id instead")

    args, _unknown = parser.parse_known_args()
    return args


async def run_async(args: argparse.Namespace) -> int:
    """Run the pipeline asynchronously."""
    # Resolve URL and repo path: named args take precedence over positional
    url = args.url or args.url_pos
    repo_path_arg = args.repo or args.repo_pos
    if not url or not repo_path_arg:
        print("Error: URL and repo path are required.", file=sys.stderr)
        return 1
    repo_path = str(Path(repo_path_arg).resolve())

    # Validate repo path
    if not Path(repo_path).exists():
        print(f"Error: Repository path does not exist: {repo_path}", file=sys.stderr)
        return 1

    if not await is_git_repository(repo_path):
        print(f"Warning: {repo_path} is not a git repository", file=sys.stderr)

    # Load config if provided
    config_data = None
    if args.config:
        config_path = str(Path(args.config).resolve())
        if not Path(config_path).exists():
            print(f"Error: Config file not found: {config_path}", file=sys.stderr)
            return 1

        try:
            raw_config = await parse_config(config_path)
            config_data = distribute_config(raw_config)
            print(f"Loaded config from: {config_path}")
        except Exception as e:
            print(f"Error parsing config: {e}", file=sys.stderr)
            return 1

    # Resolve deliverables path
    deliverables_path = deliverables_dir(repo_path)

    # Create workflow/session ID
    workflow_id = args.workflow_id or f"shannon-{int(time.time())}"

    # Build session metadata
    session_metadata = SessionMetadata(
        id=args.workspace or workflow_id,
        web_url=url,
        repo_path=repo_path,
        output_path=args.output,
    )

    # Resolve prompt directory
    prompt_dir = args.prompt_dir
    if prompt_dir:
        prompt_dir = str(Path(prompt_dir).resolve())
        print(f"Using prompt directory: {prompt_dir}")

    # API key — Ollama provider doesn't need Anthropic key
    using_ollama = os.environ.get("SHANNON_LLM_PROVIDER") == "ollama"
    api_key = args.api_key or os.environ.get("ANTHROPIC_API_KEY")
    if not api_key and not using_ollama:
        print("Warning: No API key found. Set ANTHROPIC_API_KEY or pass --api-key", file=sys.stderr)

    # Run the pipeline
    print(f"Starting Shannon pipeline for {url}")
    print(f"  Repo path: {repo_path}")
    print(f"  Deliverables: {deliverables_path}")
    print(f"  Workflow: {workflow_id}")
    if args.testing:
        print("  Mode: pipeline testing (fast)")

    try:
        if args.stream:
            result = await run_pipeline(
                web_url=url,
                repo_path=repo_path,
                deliverables_path=deliverables_path,
                session_metadata=session_metadata,
                workflow_id=workflow_id,
                config_data=config_data,
                pipeline_testing_mode=args.testing,
                prompt_dir=prompt_dir,
                api_key=api_key,
                model_override=args.model,
                stream=True,
                thread_id=args.workspace or workflow_id,
            )

            print("\nPipeline streaming updates:\n")
            async for chunk in result:
                print(json.dumps(chunk, indent=2))

        else:
            result = await run_pipeline(
                web_url=url,
                repo_path=repo_path,
                deliverables_path=deliverables_path,
                session_metadata=session_metadata,
                workflow_id=workflow_id,
                config_data=config_data,
                pipeline_testing_mode=args.testing,
                prompt_dir=prompt_dir,
                api_key=api_key,
                model_override=args.model,
                stream=False,
                thread_id=args.workspace or workflow_id,
            )

            if isinstance(result, dict):
                status = result.get("status", "unknown")
                completed = len(result.get("completed_agents", []))
                failed = result.get("failed_agent")
                error = result.get("error")

                print("\nPipeline complete:")
                print(f"  Status: {status}")
                print(f"  Agents completed: {completed}")
                if failed:
                    print(f"  Failed agent: {failed}")
                if error:
                    print(f"  Error: {error}")

                if result.get("final_report"):
                    report_path = deliverables_dir(repo_path) / "comprehensive_security_assessment_report.md"
                    with open(report_path, "w") as f:
                        f.write(result["final_report"])
                    print(f"  Report saved to: {report_path}")

                return 0 if status == "completed" else 1

    except Exception as e:
        print(f"Pipeline failed: {e}", file=sys.stderr)
        return 1

    return 0


async def run_agent_async(argv: list[str]) -> int:
    """Run a single standalone PRD_1 specialist agent.

    Usage:
        python -m ada.src.main agent --list
        python -m ada.src.main agent <name> --target <t> [--workspace <dir>] [--model ...]
    """
    from ada.src.standalone import run_standalone_agent
    from ada.src.types.standalone_agents import STANDALONE_AGENTS, list_standalone_agents

    parser = argparse.ArgumentParser(
        prog="ada agent",
        description="Run a single standalone security agent",
    )
    parser.add_argument("name", nargs="?", help="Agent name (see --list)")
    parser.add_argument("--list", action="store_true", help="List available standalone agents")
    parser.add_argument("--target", "-t", type=str, help="Target (domain / URL / host)")
    parser.add_argument("--workspace", "-w", type=str, default="./engagement",
                        help="Workspace directory (default: ./engagement)")
    parser.add_argument("--model", type=str, help="Override LLM model")
    parser.add_argument("--asn", type=str, default="", help="Target ASN (reconnaissance)")
    parser.add_argument("--cidr", type=str, default="", help="Target CIDR (reconnaissance)")
    parser.add_argument("--scope-domain", action="append", default=[],
                        help="Additional in-scope domain (repeatable)")
    parser.add_argument("--scope-cidr", action="append", default=[],
                        help="Additional in-scope CIDR (repeatable)")
    parser.add_argument("--scope-all", action="store_true",
                        help="Disable scope enforcement (use only with explicit authorization)")
    args, _unknown = parser.parse_known_args(argv)

    if args.list or not args.name:
        print("Available standalone agents:\n")
        for name in list_standalone_agents():
            defn = STANDALONE_AGENTS[name]
            tools = ", ".join(defn.tool_names) or "—"
            print(f"  {name:<24} {defn.display_name}")
            print(f"  {'':<24} tools: {tools}")
        if not args.name and not args.list:
            print("\nProvide an agent name and --target to run one.")
        return 0

    if args.name not in STANDALONE_AGENTS:
        print(f"Error: unknown agent '{args.name}'. Use --list to see options.", file=sys.stderr)
        return 1
    if not args.target:
        print("Error: --target is required to run an agent.", file=sys.stderr)
        return 1

    if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("SHANNON_LLM_PROVIDER")):
        print("Warning: No API key found. Set ANTHROPIC_API_KEY.", file=sys.stderr)

    workspace = str(Path(args.workspace).resolve())
    print(f"Running {args.name} against {args.target}")
    print(f"  Workspace: {workspace}")

    result = await run_standalone_agent(
        args.name,
        args.target,
        workspace,
        model_override=args.model,
        target_asn=args.asn,
        target_cidr=args.cidr,
        scope_domains=args.scope_domain,
        scope_cidrs=args.scope_cidr,
        scope_all=args.scope_all,
    )

    print("\nAgent run complete:")
    print(f"  Status: {result['status']}")
    print(f"  Deliverable: {result['deliverable']} "
          f"({'written' if result['deliverable_produced'] else 'missing'})")
    if result.get("error"):
        print(f"  Error: {result['error']}")
    return 0 if result["status"] == "completed" else 1


def run_tools_command(argv: list[str]) -> int:
    """`tools doctor` — report tool availability and intel/cache health."""
    from ada.src.services.cache import cache_dir
    from ada.src.tools.tool_registry import ToolRegistry

    sub = argv[0] if argv else "doctor"
    if sub != "doctor":
        print(f"Unknown tools subcommand '{sub}'. Try: tools doctor", file=sys.stderr)
        return 1

    registry = ToolRegistry()
    print(registry.summary())

    print("\nPlugins (ada.tools entry points):")
    if registry.plugins:
        for name in registry.plugins:
            print(f"  ✓ {name}")
    else:
        print("  none discovered")

    print("\nIntelligence sources:")
    print(f"  NVD API key:  {'set' if os.environ.get('SHANNON_NVD_API_KEY') else 'unset (lower rate limit)'}")
    print(f"  LLM API key:  {'set' if os.environ.get('ANTHROPIC_API_KEY') else 'unset'}")

    print("\nCache:")
    base = cache_dir()
    print(f"  Directory: {base}")
    for ns in ("mitre", "kev"):
        d = base / ns
        files = list(d.glob("*.json")) if d.exists() else []
        print(f"  {ns}: {'cached' if files else 'empty'}")

    available = sum(1 for v in registry.check_all().values() if v)
    print(f"\n{available}/{len(registry.check_all())} tools available on PATH.")
    return 0


def run_report_command(argv: list[str]) -> int:
    """`report` — render an engagement's findings into a report."""
    from ada.src.engagement import EngagementManager
    from ada.src.services.reporting import generate_report, push_defectdojo

    parser = argparse.ArgumentParser(prog="ada report", description="Generate an engagement report")
    parser.add_argument("--engagement", "-e", required=True, help="Engagement name")
    parser.add_argument("--type", "-t", default="technical",
                        choices=["technical", "executive", "scorecard"], help="Report type")
    parser.add_argument("--format", "-f", default="md", choices=["md", "csv", "pdf"], help="Output format")
    parser.add_argument("--model", type=str, help="Model name to stamp in the report")
    parser.add_argument("--push", choices=["defectdojo"], help="Push the report to a tracker")
    parser.add_argument("--url", type=str, help="DefectDojo base URL")
    parser.add_argument("--dd-api-key", type=str, help="DefectDojo API token")
    parser.add_argument("--dd-engagement-id", type=int, help="DefectDojo engagement id")
    args, _unknown = parser.parse_known_args(argv)

    try:
        engagement = EngagementManager().open(args.engagement)
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out = generate_report(engagement, report_type=args.type, fmt=args.format, model=args.model)
    print(f"Report written to: {out}")

    if args.push == "defectdojo":
        if not (args.url and args.dd_api_key and args.dd_engagement_id is not None):
            print("Error: --push defectdojo needs --url, --dd-api-key, --dd-engagement-id", file=sys.stderr)
            return 1
        result = push_defectdojo(out, url=args.url, api_key=args.dd_api_key,
                                 engagement_id=args.dd_engagement_id)
        print(f"Pushed to DefectDojo: {result.get('id', result)}")
    return 0


_USAGE = """ada — AI Security Operator

Usage:
  ada tui                                Launch the Sentinel workstation (TUI)
  ada agent --list                       List the specialist agents
  ada agent <name> --target <t> [opts]   Run one agent against a target
  ada tools doctor                       Report tool / intelligence / cache health
  ada report -e <engagement> [opts]      Render a report from engagement findings
  ada --url <url> --repo <path> [opts]   Run the full web-pentest pipeline

Common agent options:
  --workspace <dir>     Engagement workspace (default ./engagement)
  --model <id>          Override the LLM model
  --scope-domain <d>    Add an in-scope domain (repeatable)
  --scope-cidr <c>      Add an in-scope CIDR (repeatable)
  --scope-all           Disable scope enforcement (authorized use only)

Examples:
  ada agent --list
  ada agent security-research --target "Apache 2.4.49"
  ada agent reconnaissance --target example.com --workspace ./engagement
  ada tools doctor
"""


def main() -> int:
    """CLI entry point."""
    # Force UTF-8 output so glyphs (✓/✗, em dashes) don't crash on a cp1252
    # console (default on Windows when launched via the `ada` script).
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")

    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(_USAGE)
        return 0
    if argv[0] == "agent":
        return asyncio.run(run_agent_async(argv[1:]))
    if argv[0] == "tools":
        return run_tools_command(argv[1:])
    if argv[0] == "report":
        return run_report_command(argv[1:])
    if argv[0] == "tui":
        try:
            from ada.src.tui.app import main as tui_main
        except ImportError as exc:
            print(f"TUI dependencies missing ({exc}). Install with: pip install textual", file=sys.stderr)
            return 1
        return tui_main()
    args = parse_cli_args()
    return asyncio.run(run_async(args))


if __name__ == "__main__":
    sys.exit(main())
