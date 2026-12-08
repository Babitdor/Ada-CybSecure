"""LLM providers: which chat-model class to build, and how to list models.

Configuration lives in the environment (normally ``.env``, written by the TUI
onboarding / ``nova-secure setup``):

    ADA_LLM_PROVIDER   one of PROVIDERS (default: ollama)
    ADA_LLM_MODEL      model id at that provider
    ADA_LLM_BASE_URL   API base URL (default: the provider's)
    ADA_LLM_API_KEY    API key (not needed for a local Ollama daemon)

Every provider speaks one of three wire protocols (``kind``): Ollama's native
API, the OpenAI Chat Completions API, or Anthropic Messages. OpenCode Zen,
Command Code and custom endpoints are OpenAI-compatible presets.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass

import httpx


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    kind: str  # "ollama" | "openai" | "anthropic"
    base_url: str
    needs_key: bool


PROVIDERS: dict[str, Provider] = {p.id: p for p in [
    Provider("ollama", "Ollama (local daemon)", "ollama", "http://localhost:11434", False),
    Provider("ollama-cloud", "Ollama Cloud", "ollama", "https://ollama.com", True),
    Provider("openai", "OpenAI", "openai", "https://api.openai.com/v1", True),
    Provider("anthropic", "Anthropic", "anthropic", "https://api.anthropic.com", True),
    # Zen serves GPT models only on /responses; its other models use chat/completions.
    Provider("opencode", "OpenCode Zen", "openai", "https://opencode.ai/zen/v1", True),
    Provider("commandcode", "Command Code", "openai", "https://api.commandcode.ai/provider/v1", True),
    Provider("custom", "Custom OpenAI-compatible endpoint", "openai", "", False),
]}

DEFAULT_PROVIDER = "ollama"
DEFAULT_MODEL = "deepseek-v4-flash:cloud"


def is_configured() -> bool:
    """True once a provider or model has been chosen (pre-provider .env files set only the model)."""
    return bool(os.environ.get("ADA_LLM_PROVIDER") or os.environ.get("ADA_LLM_MODEL"))


def current() -> dict:
    """The active settings, with provider defaults filled in. The key itself is never returned."""
    pid = os.environ.get("ADA_LLM_PROVIDER") or DEFAULT_PROVIDER
    p = PROVIDERS.get(pid, PROVIDERS[DEFAULT_PROVIDER])
    return {
        "provider": p.id,
        "model": os.environ.get("ADA_LLM_MODEL", DEFAULT_MODEL),
        "base_url": os.environ.get("ADA_LLM_BASE_URL") or p.base_url,
        "has_key": bool(os.environ.get("ADA_LLM_API_KEY")),
    }


def provider_list() -> list[dict]:
    return [asdict(p) for p in PROVIDERS.values()]


def build_chat_model(model: str | None = None, provider: str | None = None):
    """Build the LangChain chat model for the configured (or given) provider."""
    cfg = current()
    p = PROVIDERS[provider or cfg["provider"]]
    model = model or cfg["model"]
    same = p.id == cfg["provider"]
    base_url = cfg["base_url"] if same else p.base_url
    api_key = os.environ.get("ADA_LLM_API_KEY") if same else None

    if p.kind == "ollama":
        from langchain_ollama import ChatOllama

        kwargs: dict = {"model": model, "base_url": base_url, "temperature": 0.1, "num_predict": 16384}
        if api_key:  # ChatOllama has no api_key field; Ollama Cloud takes a Bearer header
            kwargs["client_kwargs"] = {"headers": {"Authorization": f"Bearer {api_key}"}}
        return ChatOllama(**kwargs)
    if p.kind == "anthropic":
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=model, api_key=api_key, base_url=base_url,
                             temperature=0.1, max_tokens=16384)
    from langchain_openai import ChatOpenAI

    # Keyless local servers (LM Studio, vLLM, …) still need a non-empty key for the SDK.
    return ChatOpenAI(model=model, base_url=base_url, api_key=api_key or "not-needed",
                      temperature=0.1)


def model_from_override(override: str):
    """``"<provider>:<model>"`` picks a provider; anything else is a model id for the configured one."""
    prefix, _, rest = override.partition(":")
    if rest and prefix in PROVIDERS:
        return build_chat_model(rest, prefix)
    return build_chat_model(override)


def list_models(provider: str, base_url: str, api_key: str | None) -> list[str]:
    """Ask the provider which models it serves. Raises on HTTP/network errors."""
    p = PROVIDERS[provider]
    base = (base_url or p.base_url).rstrip("/")
    headers: dict[str, str] = {}
    if p.kind == "ollama":
        url = f"{base}/api/tags"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    elif p.kind == "anthropic":
        url = f"{base}/v1/models?limit=1000"
        headers = {"x-api-key": api_key or "", "anthropic-version": "2023-06-01"}
    else:
        url = f"{base}/models"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    resp = httpx.get(url, headers=headers, timeout=15)
    resp.raise_for_status()
    data = resp.json()
    if p.kind == "ollama":
        return [m["name"] for m in data.get("models", [])]
    return sorted(m["id"] for m in data.get("data", []))
