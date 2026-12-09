"""Prompt manager — loads and interpolates prompt templates.

Mirrors apps/worker/src/services/prompt-manager.ts
"""

import re
from pathlib import Path

from ada.src.types import DistributedConfig
from ada.src.types import PentestError

# Default prompts directory — ada/src/prompts (this file lives in ada/src/services/)
_DEFAULT_PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts"

# Template variables that get interpolated
_TEMPLATE_VARS = {
    "WEB_URL": "{{WEB_URL}}",
    "REPO_PATH": "{{REPO_PATH}}",
    "PLAYWRIGHT_SESSION": "{{PLAYWRIGHT_SESSION}}",
    "RULES_AVOID": "{{RULES_AVOID}}",
    "RULES_FOCUS": "{{RULES_FOCUS}}",
    "LOGIN_INSTRUCTIONS": "{{LOGIN_INSTRUCTIONS}}",
    "DESCRIPTION": "{{DESCRIPTION}}",
    "AUTH_CONTEXT": "{{AUTH_CONTEXT}}",
}


async def load_prompt(
    template_name: str,
    variables: dict[str, str] | None = None,
    config: DistributedConfig | None = None,
    pipeline_testing_mode: bool = False,
    logger=None,
    prompt_dir: str | None = None,
) -> str:
    """Load a prompt template, process includes, and interpolate variables."""
    base_dir = Path(prompt_dir) if prompt_dir else _DEFAULT_PROMPTS_DIR

    # Determine template file path
    if pipeline_testing_mode:
        template_path = base_dir / "pipeline-testing" / f"{template_name}.txt"
    else:
        template_path = base_dir / f"{template_name}.txt"

    if not template_path.exists():
        # Fall back to non-testing template
        template_path = base_dir / f"{template_name}.txt"

    if not template_path.exists():
        # Try subdirectory
        template_path = base_dir / f"{template_name}.txt"
        if not template_path.exists():
            raise PentestError(
                f"Prompt template not found: {template_name} (at {base_dir})",
                "prompt",
                False,
                {"template_name": template_name, "base_dir": str(base_dir)},
            )

    # Read template
    loop = None
    try:
        import asyncio
        loop = asyncio.get_event_loop()
    except RuntimeError:
        pass

    if loop:
        content = await loop.run_in_executor(None, lambda: template_path.read_text(encoding="utf-8"))
    else:
        content = template_path.read_text(encoding="utf-8")

    # Process @include() directives
    content = await _process_includes(content, base_dir)

    # Interpolate variables
    content = await _interpolate_variables(content, variables or {}, config, logger)

    return content


async def _process_includes(content: str, base_dir: Path) -> str:
    """Process @include(filename) directives."""
    include_regex = re.compile(r"@include\(([^)]+)\)")

    async def _replace_include(match: re.Match) -> str:
        raw_path = match.group(1).strip()
        include_path = (base_dir / raw_path).resolve()

        # Prevent path traversal
        if not str(include_path).startswith(str(base_dir.resolve())):
            raise PentestError(
                f"Path traversal detected in @include(): {raw_path}",
                "prompt",
                False,
                {"include_path": str(include_path), "base_dir": str(base_dir)},
            )

        if not include_path.exists():
            return f"<!-- include not found: {raw_path} -->"

        return include_path.read_text(encoding="utf-8")

    # Process all includes
    while include_regex.search(content):
        content = await _replace_includes(content, include_regex, _replace_include)

    return content


async def _replace_includes(content: str, regex: re.Pattern, replace_fn) -> str:
    """Replace include directives in content."""
    import asyncio

    matches = list(regex.finditer(content))
    if not matches:
        return content

    replacements = await asyncio.gather(*[replace_fn(m) for m in matches])

    result = content
    for match, replacement in zip(matches, replacements):
        result = result.replace(match.group(0), replacement, 1)

    return result


async def _interpolate_variables(
    template: str,
    variables: dict[str, str],
    config: DistributedConfig | None = None,
    logger=None,
) -> str:
    """Interpolate template variables with provided values."""
    web_url = variables.get("web_url", "")
    repo_path = variables.get("repo_path", "")

    result = template

    # Any {{KEY}} the caller passed by name (e.g. the operator's ENGAGEMENT,
    # SCOPE, GRAPH_SUMMARY). The fixed names below keep their defaults.
    for key, value in variables.items():
        result = result.replace("{{" + key + "}}", str(value))

    # Basic variable substitution
    result = result.replace("{{WEB_URL}}", web_url)
    result = result.replace("{{REPO_PATH}}", repo_path)
    result = result.replace("{{PLAYWRIGHT_SESSION}}", variables.get("PLAYWRIGHT_SESSION", "agent1"))

    # Standalone-agent target variables (used by reconnaissance.txt and future agents)
    result = result.replace("{{TARGET_DOMAIN}}", variables.get("target_domain", ""))
    result = result.replace("{{TARGET_ASN}}", variables.get("target_asn", ""))
    result = result.replace("{{TARGET_CIDR}}", variables.get("target_cidr", ""))

    result = result.replace("{{AUTH_CONTEXT}}", _build_auth_context(config))
    result = result.replace("{{DESCRIPTION}}", f"Description: {config.description}" if config and config.description else "")

    if config:
        has_avoid = bool(config.avoid)
        has_focus = bool(config.focus)

        if not has_avoid and not has_focus:
            clean_rules = "<rules>\nNo specific rules or focus areas provided for this test.\n</rules>"
            result = re.sub(r"<rules>[\s\S]*?</rules>", clean_rules, result)
        else:
            avoid_rules = "\n".join(f"- {r.description}" for r in config.avoid) if has_avoid else "None"
            focus_rules = "\n".join(f"- {r.description}" for r in config.focus) if has_focus else "None"
            result = result.replace("{{RULES_AVOID}}", avoid_rules)
            result = result.replace("{{RULES_FOCUS}}", focus_rules)

        if config.authentication and config.authentication.login_flow:
            login_instructions = await _build_login_instructions(config.authentication)
            result = result.replace("{{LOGIN_INSTRUCTIONS}}", login_instructions)
        else:
            result = result.replace("{{LOGIN_INSTRUCTIONS}}", "")
    else:
        result = result.replace("{{RULES_AVOID}}", "None")
        result = result.replace("{{RULES_FOCUS}}", "None")
        result = result.replace("{{LOGIN_INSTRUCTIONS}}", "")

    return result


def _build_auth_context(config: DistributedConfig | None) -> str:
    """Build authentication context string for prompt interpolation."""
    if not config or not config.authentication:
        return "No authentication configured - unauthenticated testing only"

    auth = config.authentication
    lines = [
        f"- Login type: {auth.login_type.upper()}",
        f"- Username: {auth.credentials.username}",
        f"- Login URL: {auth.login_url}",
    ]
    if auth.credentials.totp_secret:
        lines.append("- MFA: TOTP enabled")

    return "\n".join(lines)


async def _build_login_instructions(authentication) -> str:
    """Build login instructions from authentication config."""

    prompts_base = _DEFAULT_PROMPTS_DIR
    login_path = prompts_base / "shared" / "login-instructions.txt"

    if not login_path.exists():
        return f"Login instructions for {authentication.login_type} auth at {authentication.login_url}"

    content = login_path.read_text(encoding="utf-8")

    # Extract sections based on login type
    login_type = authentication.login_type.upper()

    def get_section(text: str, section_name: str) -> str:
        pattern = rf"<!-- BEGIN:{section_name} -->([\s\S]*?)<!-- END:{section_name} -->"
        match = re.search(pattern, text)
        return match.group(1).strip() if match else ""

    common = get_section(content, "COMMON")
    auth_section = get_section(content, login_type)
    verification = get_section(content, "VERIFICATION")

    if not common and not auth_section and not verification:
        instructions = content
    else:
        instructions = "\n\n".join(s for s in [common, auth_section, verification] if s)

    # Interpolate credentials
    user_instructions = "\n".join(authentication.login_flow or [])

    if authentication.credentials:
        user_instructions = user_instructions.replace("$username", authentication.credentials.username)
        user_instructions = user_instructions.replace("$password", authentication.credentials.password)
        if authentication.credentials.totp_secret:
            user_instructions = user_instructions.replace(
                "$totp",
                f'generated TOTP code using secret "{authentication.credentials.totp_secret}"',
            )

    instructions = instructions.replace("{{user_instructions}}", user_instructions)

    if authentication.credentials.totp_secret:
        instructions = instructions.replace("{{totp_secret}}", authentication.credentials.totp_secret)

    return instructions
