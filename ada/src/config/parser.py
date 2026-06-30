"""YAML Config parser with JSON Schema validation.

Mirrors apps/worker/src/config-parser.ts
"""

import json
import re
from pathlib import Path

import yaml

from ada.src.types.config import (
    Authentication,
    Config,
    Credentials,
    DistributedConfig,
    PipelineConfig,
    Rule,
    Rules,
    SuccessCondition,
)
from ada.src.types.errors import ErrorCode, PentestError

# Paths — schema lives in apps/worker/configs/ (shared across both workers)
_CONFIGS_DIR = Path(__file__).resolve().parent.parent.parent.parent / "worker" / "configs"

_DANGEROUS_PATTERNS: list[re.Pattern] = [
    re.compile(r"\.\./"),
    re.compile(r"[<>]"),
    re.compile(r"javascript:", re.IGNORECASE),
    re.compile(r"data:", re.IGNORECASE),
    re.compile(r"file:", re.IGNORECASE),
]


def _load_schema() -> dict:
    """Load the JSON Schema from configs/config-schema.json."""
    schema_path = _CONFIGS_DIR / "config-schema.json"
    if not schema_path.exists():
        raise PentestError(
            f"Config schema not found at {schema_path}",
            "config",
            False,
            {"schema_path": str(schema_path)},
            ErrorCode.CONFIG_NOT_FOUND,
        )
    with open(schema_path) as f:
        return json.load(f)


def _validate_schema(data: dict) -> list[str]:
    """Validate config against JSON Schema using jsonschema."""
    import jsonschema

    schema = _load_schema()
    try:
        jsonschema.validate(data, schema)
        return []
    except jsonschema.ValidationError as e:
        return [e.message]


def _sanitize_input(value: str) -> str:
    """Sanitize dangerous patterns in config values."""
    for pattern in _DANGEROUS_PATTERNS:
        if pattern.search(value):
            raise PentestError(
                f"Dangerous pattern detected in config value: {pattern.pattern}",
                "config",
                False,
                {"value": value},
                ErrorCode.CONFIG_VALIDATION_FAILED,
            )
    return value


def parse_config_yaml(config_yaml: str) -> Config:
    """Parse a YAML string into a Config object."""
    try:
        data = yaml.safe_load(config_yaml)
    except yaml.YAMLError as e:
        raise PentestError(
            f"Failed to parse YAML: {e}",
            "config",
            False,
            {"original_error": str(e)},
            ErrorCode.CONFIG_PARSE_ERROR,
        ) from e

    if not isinstance(data, dict):
        raise PentestError(
            "Config must be a YAML dictionary",
            "config",
            False,
            {},
            ErrorCode.CONFIG_PARSE_ERROR,
        )

    # Validate against schema
    errors = _validate_schema(data)
    if errors:
        raise PentestError(
            f"Config validation failed: {'; '.join(errors)}",
            "config",
            False,
            {"errors": errors},
            ErrorCode.CONFIG_VALIDATION_FAILED,
        )

    return _dict_to_config(data)


async def parse_config(config_path: str) -> Config:
    """Parse a YAML config file into a Config object."""
    path = Path(config_path)
    if not path.exists():
        raise PentestError(
            f"Config file not found: {config_path}",
            "config",
            False,
            {"config_path": config_path},
            ErrorCode.CONFIG_NOT_FOUND,
        )

    content = await _read_file_async(path)
    return parse_config_yaml(content)


async def _read_file_async(path: Path) -> str:
    """Async file read using low-level I/O."""
    import asyncio

    loop = asyncio.get_event_loop()

    def _read():
        with open(path) as f:
            return f.read()

    return await loop.run_in_executor(None, _read)


def _dict_to_config(data: dict) -> Config:
    """Convert a raw dict to a Config dataclass."""
    rules_data = data.get("rules", {})
    rules = _parse_rules(rules_data) if rules_data else None

    auth_data = data.get("authentication")
    authentication = _parse_authentication(auth_data) if auth_data else None

    pipeline_data = data.get("pipeline")
    pipeline = _parse_pipeline(pipeline_data) if pipeline_data else None

    return Config(
        rules=rules,
        authentication=authentication,
        pipeline=pipeline,
        description=_sanitize_input(data.get("description", "")),
    )


def _parse_rules(data: dict) -> Rules:
    avoid = [_parse_rule(r) for r in data.get("avoid", [])]
    focus = [_parse_rule(r) for r in data.get("focus", [])]
    return Rules(avoid=avoid, focus=focus)


def _parse_rule(data: dict) -> Rule:
    return Rule(
        description=_sanitize_input(data.get("description", "")),
        type=data.get("type", "path"),
        url_path=_sanitize_input(data.get("url_path", "")),
    )


def _parse_authentication(data: dict) -> Authentication:
    creds_data = data.get("credentials", {})
    credentials = Credentials(
        username=creds_data.get("username", ""),
        password=creds_data.get("password", ""),
        totp_secret=creds_data.get("totp_secret"),
    )

    sc_data = data.get("success_condition")
    success_condition = _parse_success_condition(sc_data) if sc_data else None

    return Authentication(
        login_type=data.get("login_type", "form"),
        login_url=_sanitize_input(data.get("login_url", "")),
        credentials=credentials,
        login_flow=data.get("login_flow", []),
        success_condition=success_condition,
    )


def _parse_success_condition(data: dict) -> SuccessCondition:
    return SuccessCondition(
        type=data.get("type", "url_contains"),
        value=_sanitize_input(data.get("value", "")),
    )


def _parse_pipeline(data: dict) -> PipelineConfig:
    return PipelineConfig(
        retry_preset=data.get("retry_preset", "default"),
        max_concurrent_pipelines=data.get("max_concurrent_pipelines"),
    )


def distribute_config(config: Config) -> DistributedConfig:
    """Distribute config rules into avoid/focus lists."""
    avoid = list(config.rules.avoid) if config.rules else []
    focus = list(config.rules.focus) if config.rules else []
    return DistributedConfig(
        avoid=avoid,
        focus=focus,
        authentication=config.authentication,
        description=config.description or "",
    )
