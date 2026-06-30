"""Configuration type definitions.

Mirrors apps/worker/src/types/config.ts
"""

from dataclasses import dataclass, field
from typing import Literal


LoginType = Literal["form", "sso", "api", "basic"]
RuleType = Literal["path", "subdomain", "domain", "method", "header", "parameter"]
RetryPreset = Literal["default", "subscription"]


@dataclass
class Rule:
    description: str
    type: RuleType
    url_path: str


@dataclass
class Rules:
    avoid: list[Rule] = field(default_factory=list)
    focus: list[Rule] = field(default_factory=list)


@dataclass
class SuccessCondition:
    type: Literal["url_contains", "element_present", "url_equals_exactly", "text_contains"]
    value: str


@dataclass
class Credentials:
    username: str
    password: str
    totp_secret: str | None = None


@dataclass
class Authentication:
    login_type: LoginType
    login_url: str
    credentials: Credentials
    login_flow: list[str] = field(default_factory=list)
    success_condition: SuccessCondition | None = None


@dataclass
class PipelineConfig:
    retry_preset: RetryPreset = "default"
    max_concurrent_pipelines: int | None = None


@dataclass
class Config:
    rules: Rules | None = None
    authentication: Authentication | None = None
    pipeline: PipelineConfig | None = None
    description: str | None = None


@dataclass
class DistributedConfig:
    """Post-distribution config — fully resolved."""
    avoid: list[Rule] = field(default_factory=list)
    focus: list[Rule] = field(default_factory=list)
    authentication: Authentication | None = None
    description: str = ""


@dataclass
class ProviderConfig:
    """LLM provider configuration."""
    provider_type: str | None = None  # 'anthropic_api', 'bedrock', 'vertex', 'litellm_router'
    api_key: str | None = None
    aws_region: str | None = None
    aws_access_key_id: str | None = None
    aws_secret_access_key: str | None = None
    gcp_region: str | None = None
    gcp_project_id: str | None = None
    gcp_credentials_path: str | None = None
    base_url: str | None = None
    auth_token: str | None = None
    model_overrides: dict[str, str] | None = None
    supports_structured_output: bool | None = None


@dataclass
class ContainerConfig:
    """Runtime config for DI container."""
    deliverables_subdir: str = ".shannon/deliverables"
    audit_dir: str = "./workspaces"
    api_key: str | None = None
    prompt_dir: str | None = None
    provider_config: ProviderConfig | None = None
