"""Minimal .env loader, shared by every Nova-Secure entry point.

Kept as a standalone module (no other ada.src imports) so any entry point —
``ada.src.main``, ``ada.src.bridge``, or a future one — can load ``.env``
without pulling in heavier dependencies just for this one function.

Secrets (``SECRETS``) never live in ``.env`` when the OS has a keychain:
they go to the OS credential store through ``keyring`` (Windows Credential
Manager, macOS Keychain, Secret Service on Linux), which encrypts them at rest
for the logged-in user. ``load_dotenv`` moves a plaintext secret it finds in
``.env`` into the keychain and strips it from the file. Without a keychain
(e.g. a headless container) secrets stay in ``.env``, written owner-only.
A real environment variable always wins over both.
"""

from __future__ import annotations

import os
from pathlib import Path

SERVICE = "nova-secure"
SECRETS = ("ADA_LLM_API_KEY", "ADA_NVD_API_KEY", "ADA_NEO4J_PASSWORD", "ADA_TOR_CONTROL_PASSWORD")


def _account(name: str, provider: str | None = None) -> str:
    """Keychain account. LLM keys are per provider, so switching back keeps the old key."""
    if name == "ADA_LLM_API_KEY":
        return f"{name}@{provider or os.environ.get('ADA_LLM_PROVIDER') or 'ollama'}"
    return name


def get_secret(name: str, provider: str | None = None) -> str | None:
    try:
        import keyring

        return keyring.get_password(SERVICE, _account(name, provider))
    except Exception:
        return None


def _store(name: str, value: str | None, provider: str | None = None) -> bool:
    """Put (or with None, delete) a secret in the keychain. False if there is no usable keychain."""
    try:
        import keyring

        account = _account(name, provider)
        if value is None:
            if keyring.get_password(SERVICE, account) is not None:
                keyring.delete_password(SERVICE, account)
            return True
        keyring.set_password(SERVICE, account, value)
        # Read back: the null backend "succeeds" without storing anything.
        return keyring.get_password(SERVICE, account) == value
    except Exception:
        return False


def _parse(p: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        if key.strip():
            out[key.strip()] = val.strip().strip("\"'")
    return out


def _rewrite(p: Path, settings: dict[str, str | None]) -> None:
    """Rewrite keys in place, append new ones, drop those set to None; keep every other line."""
    lines = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
    out: list[str] = []
    seen: set[str] = set()
    for line in lines:
        key = line.partition("=")[0].strip()
        if key in settings and not line.lstrip().startswith("#"):
            seen.add(key)
            if settings[key] is not None:
                out.append(f"{key}={settings[key]}")
        else:
            out.append(line)
    out += [f"{k}={v}" for k, v in settings.items() if k not in seen and v is not None]
    p.write_text("\n".join(out) + "\n", encoding="utf-8")
    try:
        os.chmod(p, 0o600)  # owner-only; a no-op beyond read-only on Windows
    except OSError:
        pass


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ, then secrets from the keychain.

    Existing environment variables always win (never overwritten).
    """
    p = Path(path)
    values = _parse(p) if p.exists() else {}
    for key, val in values.items():
        os.environ.setdefault(key, val)
    provider = values.get("ADA_LLM_PROVIDER") or os.environ.get("ADA_LLM_PROVIDER")
    moved = [k for k in SECRETS if values.get(k) and _store(k, values[k], provider)]
    if moved:
        _rewrite(p, dict.fromkeys(moved))
    for key in SECRETS:
        if key not in os.environ and (val := get_secret(key, provider)):
            os.environ[key] = val


def update_dotenv(settings: dict[str, str | None], path: str = ".env") -> list[str]:
    """Write settings into .env (secrets into the keychain) and os.environ.

    Existing keys are rewritten in place, new ones appended, ``None`` removes
    the key. Comments and every other line are kept. Returns the secrets that
    had to be written to .env in plaintext because no keychain is available.
    """
    provider = settings.get("ADA_LLM_PROVIDER") or os.environ.get("ADA_LLM_PROVIDER")
    file_settings = dict(settings)
    plaintext: list[str] = []
    for key in SECRETS:
        if key in settings:
            if _store(key, settings[key], provider):
                file_settings[key] = None
            elif settings[key] is not None:
                plaintext.append(key)
    _rewrite(Path(path), file_settings)
    for k, v in settings.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    return plaintext
