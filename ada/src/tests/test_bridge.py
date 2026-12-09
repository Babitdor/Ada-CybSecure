"""Tests for the headless controller behind the Rust TUI (ada/src/bridge.py)
and the LLM provider layer it configures (ada/src/providers.py).

Offline: no LLM, network, or real tools. The Rust side has its own tests
(`cargo test` in crates/ada-cli) for rendering, key handling and onboarding.
"""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from ada.src import bridge, providers
from ada.src.dotenv import load_dotenv, update_dotenv

LLM_VARS = ("ADA_LLM_PROVIDER", "ADA_LLM_MODEL", "ADA_LLM_BASE_URL", "ADA_LLM_API_KEY")


@pytest.fixture()
def engagements_dir(monkeypatch, tmp_path):
    """Isolated engagements, an empty cwd (so .env writes land in tmp) and no LLM config."""
    monkeypatch.setenv("ADA_ENGAGEMENTS", str(tmp_path / "engagements"))
    monkeypatch.chdir(tmp_path)
    for var in LLM_VARS:
        monkeypatch.delenv(var, raising=False)
    yield tmp_path


@pytest.fixture()
def configured(engagements_dir, monkeypatch):
    monkeypatch.setenv("ADA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("ADA_LLM_MODEL", "tev1:0.8b")
    yield engagements_dir


def _session(onboard=False):
    events: list[dict] = []
    s = bridge.Session(lambda ev, **data: events.append({"ev": ev, **data}), onboard=onboard)
    s.events = events
    return s


@pytest.fixture()
def session(configured):
    return _session()


def _of(events, ev):
    return [e for e in events if e["ev"] == ev]


class _Resp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            req = httpx.Request("GET", "https://x/models")
            raise httpx.HTTPStatusError("boom", request=req, response=httpx.Response(self.status_code, request=req))


def _fake_get(calls, data, status=200):
    def get(url, headers=None, timeout=None):
        calls.append((url, headers))
        return _Resp(data, status)
    return get


# ── engagements / status / drawer ───────────────────────────────────

def test_status_reflects_engagement(session):
    session.start()
    assert "no engagement" in _of(session.events, "status")[-1]["text"]
    session.submit("/new acme example.com")
    assert session.engagement.name == "acme"
    status = _of(session.events, "status")[-1]["text"]
    assert "acme" in status and "ollama/tev1:0.8b" in status


def test_chat_needs_engagement(session):
    session.submit("hello")
    assert not _of(session.events, "user")
    assert _of(session.events, "line")[-1]["style"] == "warn"


def test_drawer_slash_opens_tab_with_graph(session):
    session.submit("/findings")  # no engagement yet → refused
    assert not _of(session.events, "drawer")
    session.submit("/new acme example.com")
    session.submit("/findings")
    assert _of(session.events, "drawer")[-1] == {"ev": "drawer", "tab": "findings"}
    assert _of(session.events, "graph")[-1] == {"ev": "graph", "hosts": [], "findings": []}


def test_scope_add_and_quit(session):
    session.submit("/new acme example.com")
    session.submit("/scope add 10.0.0.0/24")
    assert "10.0.0.0/24" in session.engagement.scope.cidrs
    session.submit("/quit")
    assert _of(session.events, "quit")


# ── providers ──────────────────────────────────────────────────────

@pytest.mark.parametrize("pid,cls", [
    ("ollama", "ChatOllama"), ("ollama-cloud", "ChatOllama"), ("openai", "ChatOpenAI"),
    ("anthropic", "ChatAnthropic"), ("opencode", "ChatOpenAI"), ("commandcode", "ChatOpenAI"),
])
def test_build_chat_model_per_provider(engagements_dir, monkeypatch, pid, cls):
    monkeypatch.setenv("ADA_LLM_PROVIDER", pid)
    monkeypatch.setenv("ADA_LLM_MODEL", "some-model")
    monkeypatch.setenv("ADA_LLM_API_KEY", "k")
    model = providers.build_chat_model()
    assert type(model).__name__ == cls


def test_custom_endpoint_uses_configured_base_url(engagements_dir, monkeypatch):
    monkeypatch.setenv("ADA_LLM_PROVIDER", "custom")
    monkeypatch.setenv("ADA_LLM_MODEL", "local-model")
    monkeypatch.setenv("ADA_LLM_BASE_URL", "http://127.0.0.1:1234/v1")
    model = providers.build_chat_model()  # keyless: SDK still gets a placeholder key
    assert str(model.openai_api_base) == "http://127.0.0.1:1234/v1"


def test_model_override_prefix_picks_provider(configured):
    assert type(providers.model_from_override("anthropic:claude-x")).__name__ == "ChatAnthropic"
    assert providers.model_from_override("other").model == "other"  # configured provider (ollama)


def test_pre_provider_env_still_counts_as_configured(engagements_dir, monkeypatch):
    assert not providers.is_configured()
    monkeypatch.setenv("ADA_LLM_MODEL", "deepseek-v4-flash:cloud")  # an old Ollama-only .env
    assert providers.is_configured()
    assert providers.current()["provider"] == "ollama"


@pytest.mark.parametrize("pid,data,url,expected", [
    ("ollama", {"models": [{"name": "a"}, {"name": "b"}]}, "http://localhost:11434/api/tags", ["a", "b"]),
    ("openai", {"data": [{"id": "z"}, {"id": "y"}]}, "https://api.openai.com/v1/models", ["y", "z"]),
    ("anthropic", {"data": [{"id": "c"}]}, "https://api.anthropic.com/v1/models?limit=1000", ["c"]),
])
def test_list_models_per_protocol(monkeypatch, pid, data, url, expected):
    calls: list = []
    monkeypatch.setattr(providers.httpx, "get", _fake_get(calls, data))
    assert providers.list_models(pid, "", "key") == expected
    assert calls[0][0] == url
    auth = calls[0][1]
    assert auth == ({"x-api-key": "key", "anthropic-version": "2023-06-01"} if pid == "anthropic"
                    else {"Authorization": "Bearer key"})


def test_update_dotenv_rewrites_appends_removes(engagements_dir, monkeypatch):
    monkeypatch.setenv("ADA_LLM_API_KEY", "secret")
    Path(".env").write_text("# comment\nADA_LLM_MODEL=old\nADA_LLM_API_KEY=secret\nADA_NVD_API_KEY=keep\n")
    update_dotenv({"ADA_LLM_MODEL": "m", "ADA_LLM_PROVIDER": "ollama", "ADA_LLM_API_KEY": None})
    assert Path(".env").read_text() == (
        "# comment\nADA_LLM_MODEL=m\nADA_NVD_API_KEY=keep\nADA_LLM_PROVIDER=ollama\n")
    assert os.environ["ADA_LLM_MODEL"] == "m" and "ADA_LLM_API_KEY" not in os.environ


# ── /model ─────────────────────────────────────────────────────────

async def test_slash_model_lists_then_switches(session, monkeypatch):
    monkeypatch.setattr(providers.httpx, "get", _fake_get([], {"models": [{"name": "tev1:0.8b"},
                                                                         {"name": "glm"}]}))
    session.operator = object()
    await session._slash_model([])
    assert _of(session.events, "models")[-1] == {"ev": "models", "models": ["tev1:0.8b", "glm"],
                                                 "current": "tev1:0.8b"}
    await session._slash_model(["glm"])
    assert os.environ["ADA_LLM_MODEL"] == "glm"
    assert session.operator is None  # rebuilt next turn with the new model
    assert not Path(".env").exists()  # /model is runtime-only by design


async def test_slash_model_reports_listing_errors(session, monkeypatch):
    monkeypatch.setattr(providers.httpx, "get", _fake_get([], {}, status=401))
    await session._slash_model([])
    assert not _of(session.events, "models")
    assert "HTTP 401" in _of(session.events, "line")[-1]["text"]


# ── onboarding ─────────────────────────────────────────────────────

def test_first_run_opens_onboarding_instead_of_greeting(engagements_dir):
    s = _session()
    s.start()
    assert s.events[0]["ev"] == "onboarding"
    assert {p["id"] for p in s.events[0]["providers"]} >= {
        "ollama", "openai", "anthropic", "opencode", "commandcode", "custom"}
    assert not _of(s.events, "line")


def test_setup_flag_reopens_onboarding_when_configured(configured):
    s = _session(onboard=True)
    s.start()
    assert s.events[0]["ev"] == "onboarding"
    assert s.events[0]["current"] == {"provider": "ollama", "model": "tev1:0.8b",
                                      "base_url": "http://localhost:11434", "has_key": False}


def test_save_config_writes_env_and_greets(engagements_dir, memory_keyring):
    s = _session()
    s.start()
    s.handle({"op": "save_config", "provider": "opencode", "base_url": "https://opencode.ai/zen/v1",
              "api_key": "zen-key", "model": "qwen3-coder"})
    env = Path(".env").read_text()
    assert "ADA_LLM_PROVIDER=opencode\n" in env and "ADA_LLM_MODEL=qwen3-coder\n" in env
    assert "zen-key" not in env  # the key goes to the OS keychain, never .env
    assert memory_keyring.store[("nova-secure", "ADA_LLM_API_KEY@opencode")] == "zen-key"
    assert os.environ["ADA_LLM_API_KEY"] == "zen-key"
    assert "ADA_LLM_BASE_URL" not in env  # default URL isn't persisted
    assert _of(s.events, "onboarded")
    assert {"ev": "line", "style": "title", "text": "Nova-Secure"} in s.events


def test_save_config_keeps_saved_key_for_same_provider(configured, monkeypatch, memory_keyring):
    monkeypatch.setenv("ADA_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ADA_LLM_API_KEY", "old-key")
    s = _session(onboard=True)
    s.handle({"op": "save_config", "provider": "openai", "base_url": "", "api_key": "", "model": "gpt-x"})
    assert memory_keyring.store[("nova-secure", "ADA_LLM_API_KEY@openai")] == "old-key"
    # Switching to a keyless local daemon drops the key from the session, not the keychain...
    s.handle({"op": "save_config", "provider": "ollama", "base_url": "", "api_key": "", "model": "llama"})
    assert "ADA_LLM_API_KEY" not in Path(".env").read_text() and "ADA_LLM_API_KEY" not in os.environ
    # ...so going back to OpenAI reuses the stored key.
    s.handle({"op": "save_config", "provider": "openai", "base_url": "", "api_key": "", "model": "gpt-x"})
    assert os.environ["ADA_LLM_API_KEY"] == "old-key"


def test_load_dotenv_moves_plaintext_secrets_into_keychain(engagements_dir, memory_keyring, monkeypatch):
    monkeypatch.delenv("ADA_NVD_API_KEY", raising=False)
    Path(".env").write_text("ADA_LLM_PROVIDER=openai\nADA_LLM_API_KEY=sk-1\nADA_NVD_API_KEY=nvd\n")
    load_dotenv()
    assert Path(".env").read_text() == "ADA_LLM_PROVIDER=openai\n"
    assert memory_keyring.store[("nova-secure", "ADA_LLM_API_KEY@openai")] == "sk-1"
    assert os.environ["ADA_LLM_API_KEY"] == "sk-1" and os.environ["ADA_NVD_API_KEY"] == "nvd"
    # Next launch: the key comes from the keychain alone.
    monkeypatch.delenv("ADA_LLM_API_KEY")
    load_dotenv()
    assert os.environ["ADA_LLM_API_KEY"] == "sk-1"


def test_secrets_fall_back_to_plaintext_without_keychain(engagements_dir):
    import keyring
    from keyring.backends.null import Keyring as NullKeyring

    keyring.set_keyring(NullKeyring())
    s = _session()
    s.handle({"op": "save_config", "provider": "openai", "base_url": "", "api_key": "sk-2", "model": "m"})
    assert "ADA_LLM_API_KEY=sk-2\n" in Path(".env").read_text()
    assert any("plaintext" in e["text"] for e in _of(s.events, "line"))


def test_save_config_rejects_missing_fields(engagements_dir):
    s = _session()
    s.handle({"op": "save_config", "provider": "custom", "base_url": "", "api_key": "", "model": "m"})
    assert _of(s.events, "onboard_models")[-1]["error"]
    assert not Path(".env").exists() and not _of(s.events, "onboarded")


async def test_onboarding_lists_models_with_typed_key(engagements_dir, monkeypatch):
    calls: list = []
    monkeypatch.setattr(providers.httpx, "get", _fake_get(calls, {"data": [{"id": "m1"}]}))
    s = _session()
    await s._onboard_models({"provider": "commandcode", "base_url": "https://api.commandcode.ai/provider/v1",
                             "api_key": "cc-key"})
    assert _of(s.events, "onboard_models")[-1] == {"ev": "onboard_models", "models": ["m1"], "error": ""}
    assert calls == [("https://api.commandcode.ai/provider/v1/models", {"Authorization": "Bearer cc-key"})]


def test_cancel_unconfigured_warns(engagements_dir):
    s = _session()
    s.start()
    s.handle({"op": "onboard_cancel"})
    assert _of(s.events, "onboarded")
    assert any("/setup" in e["text"] for e in _of(s.events, "line") if e["style"] == "warn")


# ── turn driving + HITL ─────────────────────────────────────────────

async def test_drive_forwards_events_and_waits_for_approval(session):
    session.submit("/new acme example.com")

    async def stream():
        yield {"kind": "token", "text": "hi"}
        yield {"kind": "tool_start", "tool": "run_security_tool", "id": "r1", "input": {"tool": "nmap"}}
        yield {"kind": "tool_output", "text": "PORT 80\n"}
        yield {"kind": "tool_end", "tool": "run_security_tool", "id": "r1",
               "output": "[error] nmap did not run\nerror: no command 'x'. Available: scan"}
        yield {"kind": "approval_required", "request": {
            "action_requests": [{"name": "run_security_tool", "args": {"path": Path("x")}}]}}

    resumed: list = []

    def resume(decisions):
        resumed.append(decisions)

        async def done():
            yield {"kind": "message", "text": "[turn complete]"}
        return done()

    task = asyncio.ensure_future(session.drive(stream(), resume))
    for _ in range(20):
        await asyncio.sleep(0)
        if _of(session.events, "approval"):
            break
    approval = _of(session.events, "approval")[-1]
    assert approval["actions"][0]["args"] == {"path": "x"}  # non-JSON args stringified
    session.handle({"op": "decision", "id": approval["id"], "approved": False})
    await task

    assert resumed == [[{"type": "reject"}]]
    kinds = [e["ev"] for e in session.events]
    assert kinds.count("busy") == 4  # outer + resumed turn, on/off each
    assert {"ev": "tool_output", "text": "PORT 80"} in session.events
    assert {"ev": "tool_start", "tool": "run_security_tool", "input": "nmap", "id": "r1"} in session.events
    # The result summary is shown, and "[error]" marks the call failed.
    assert {"ev": "tool_output",
            "id": "r1", "text": "[error] nmap did not run\nerror: no command 'x'. Available: scan"} in session.events
    assert {"ev": "tool_end", "tool": "run_security_tool", "ok": False, "id": "r1"} in session.events
    assert kinds[-4:] == ["busy", "commands", "status", "graph"]


# ── slash commands ──────────────────────────────────────────────────

def _lines(session):
    return [e["text"] for e in _of(session.events, "line")]


def test_commands_event_feeds_popup_and_completions(session):
    session.start()
    session.submit("/new acme example.com")
    ev = _of(session.events, "commands")[-1]
    names = {c["name"] for c in ev["commands"]}
    assert {"/new", "/status", "/stop", "/clear", "/help"} <= names
    assert ev["completions"]["/open"] == ["acme"]
    assert ev["completions"]["/report"] == ["technical", "executive", "scorecard"]


def test_help_groups_details_and_aliases(session):
    session.submit("/help")
    assert "Engagement" in _lines(session)[-1] and "/status" in _lines(session)[-1]
    session.submit("/? report")
    assert _lines(session)[-1].startswith("/report [type]")
    session.submit("/help quit")
    assert "aliases:" in _lines(session)[-1] and "/exit" in _lines(session)[-1]
    session.submit("/q")
    assert _of(session.events, "quit")


def test_unknown_command_suggests(session):
    session.submit("/staus")
    assert "Did you mean /status?" in _lines(session)[-1]


def test_open_without_name_lists_and_marks_current(session):
    session.submit("/new acme example.com")
    session.submit("/new beta example.org")
    session.submit("/open")
    assert "● beta" in _lines(session)[-1] and "  acme" in _lines(session)[-1]


def test_status_and_report_validation(session):
    session.submit("/status")
    assert "none" in _lines(session)[-1] and "ollama · tev1:0.8b" in _lines(session)[-1]
    session.submit("/new acme example.com")
    session.submit("/status")
    assert "engagement  acme" in _lines(session)[-1] and "0 hosts" in _lines(session)[-1]
    session.submit("/report bogus")
    assert "technical, executive, scorecard" in _lines(session)[-1]


async def test_stop_cancels_turn_and_busy_guard(session):
    session.submit("/new acme example.com")
    gate = asyncio.Event()

    async def turn():
        session.emit("busy", on=True)
        try:
            await gate.wait()
        finally:
            session.emit("busy", on=False)

    session.spawn(turn(), turn=True)
    await asyncio.sleep(0)
    session.submit("again")  # second turn refused while one runs
    assert not _of(session.events, "user") and "still working" in _lines(session)[-1]
    session.submit("/clear")
    assert not _of(session.events, "clear")
    session.handle({"op": "interrupt"})
    await asyncio.sleep(0)
    assert not session.turn_running() and "Stopped" in _lines(session)[-1]
    assert [e["on"] for e in _of(session.events, "busy")] == [True, False]
    session.submit("/clear")
    assert _of(session.events, "clear")
    session.submit("/stop")
    assert _lines(session)[-1] == "Nothing is running."


def test_retired_model_error_points_to_model_and_setup():
    msg = bridge.error_text("deepseek-v4-flash was retired on September 25 (status code: 410)")
    assert "/model" in msg and "/setup" in msg
    assert "/setup" in bridge.error_text("Add usage credits (status code: 402)")
    assert bridge.error_text("connection reset") == "error: connection reset"


# ── end-to-end over real stdio ──────────────────────────────────────

def _run_bridge(cwd, lines, *args):
    root = Path(__file__).resolve().parents[3]
    env = {k: v for k, v in os.environ.items() if k not in LLM_VARS}
    env.update(PYTHONIOENCODING="utf-8", PYTHONPATH=str(root))
    proc = subprocess.run(
        [sys.executable, "-m", "ada.src.bridge", *args],
        input="".join(json.dumps(m) + "\n" for m in lines),
        capture_output=True, text=True, encoding="utf-8", timeout=120, cwd=cwd, env=env,
    )
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]  # every line is JSON


def test_stdio_first_run_onboards_then_works(engagements_dir):
    """Fresh directory: onboarding first; saving writes .env; then normal commands work."""
    events = _run_bridge(engagements_dir, [
        {"op": "save_config", "provider": "ollama", "base_url": "", "api_key": "", "model": "llama3"},
        {"op": "input", "text": "/new acme example.com"},
        {"op": "input", "text": "/quit"},
    ])
    assert events[0]["ev"] == "onboarding"
    assert {"ev": "onboarded"} in events
    assert any(e["ev"] == "status" and "acme" in e["text"] for e in events)
    assert events[-1] == {"ev": "quit"}
    assert "ADA_LLM_MODEL=llama3" in (engagements_dir / ".env").read_text()

    # Second launch from the same directory: configured, so straight to the greeting.
    events = _run_bridge(engagements_dir, [{"op": "input", "text": "/quit"}])
    assert events[0] == {"ev": "line", "style": "title", "text": "Nova-Secure"}
