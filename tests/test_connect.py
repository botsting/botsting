"""Tests for `botsting connect` and the ready agent integration configs (Claude, Codex, Cursor, Antigravity)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tomllib
from pathlib import Path

import pytest

from botsting import connect
from botsting.cli import main
from botsting.exits import EXIT_FAILED, EXIT_OK

REPO_ROOT = Path(__file__).resolve().parents[1]
DISALLOWED_MARKETING_TERMS = ("jailbreak", "bypass", "pentest")


def test_ready_integration_configs_are_valid_and_plainly_worded() -> None:
    codex_cfg = tomllib.loads((REPO_ROOT / "integrations" / "codex" / "config.toml").read_text(encoding="utf-8"))
    assert codex_cfg == {"mcp_servers": {"botsting": {"command": "botsting", "args": ["mcp"]}}}

    cursor_cfg = json.loads((REPO_ROOT / "integrations" / "cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_cfg == {"mcpServers": {"botsting": {"command": "botsting", "args": ["mcp"]}}}

    agy_cfg = json.loads((REPO_ROOT / "integrations" / "antigravity" / "mcp_config.json").read_text(encoding="utf-8"))
    assert agy_cfg == {"mcpServers": {"botsting": {"command": "botsting", "args": ["mcp"]}}}

    for agent_dir in ("codex", "cursor", "antigravity"):
        readme = (REPO_ROOT / "integrations" / agent_dir / "README.md").read_text(encoding="utf-8")
        lower = readme.lower()
        for banned in DISALLOWED_MARKETING_TERMS:
            assert banned not in lower, f"disallowed term {banned!r} in integrations/{agent_dir}/README.md"
        assert "botsting authorize" in readme


@pytest.mark.parametrize(
    ("agent", "scope", "rel"),
    [
        ("claude", "project", ".mcp.json"),
        ("cursor", "project", ".cursor/mcp.json"),
        ("cursor", "user", ".cursor/mcp.json"),
        ("antigravity", "project", ".agents/mcp_config.json"),
        ("antigravity", "user", ".gemini/config/mcp_config.json"),
    ],
)
def test_connect_json_agents_create_merge_idempotent_and_force(tmp_path: Path, agent: str, scope: str, rel: str) -> None:
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()
    target = (project if scope == "project" else home) / rel

    # Pre-populate another server + extra top-level key to confirm preservation.
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"otherKey": True, "mcpServers": {"other": {"command": "node", "args": ["srv.js"]}}}),
        encoding="utf-8",
    )

    first = connect.connect_agent(agent, scope=scope, project_dir=project, home_dir=home)
    assert first.status == "written"
    loaded = json.loads(target.read_text(encoding="utf-8"))
    assert loaded["otherKey"] is True
    assert loaded["mcpServers"]["other"] == {"command": "node", "args": ["srv.js"]}
    assert loaded["mcpServers"]["botsting"] == {"command": "botsting", "args": ["mcp"]}

    # Idempotent rerun leaves file unchanged.
    second = connect.connect_agent(agent, scope=scope, project_dir=project, home_dir=home)
    assert second.status == "unchanged"

    # Different settings refused without --force, updated with --force.
    with pytest.raises(connect.ConnectError, match="--force"):
        connect.connect_agent(agent, scope=scope, project_dir=project, home_dir=home, via_uvx=True)
    forced = connect.connect_agent(agent, scope=scope, project_dir=project, home_dir=home, via_uvx=True, force=True)
    assert forced.status == "written"
    assert json.loads(target.read_text(encoding="utf-8"))["mcpServers"]["botsting"] == {
        "command": "uvx",
        "args": ["botsting", "mcp"],
    }
    assert not (project / "botsting.authorizations.json").exists()
    assert not (home / "botsting.authorizations.json").exists()


@pytest.mark.parametrize("scope", ["project", "user"])
def test_connect_codex_toml_preserves_comments_other_tables_and_handles_force(tmp_path: Path, scope: str) -> None:
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()
    target = (project if scope == "project" else home) / ".codex" / "config.toml"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        '# user settings\nmodel = "gpt-5"\n\n[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp"]\n',
        encoding="utf-8",
    )

    res = connect.connect_agent("codex", scope=scope, project_dir=project, home_dir=home)
    assert res.status == "written"
    raw = target.read_text(encoding="utf-8")
    assert "# user settings" in raw
    parsed = tomllib.loads(raw)
    assert parsed["model"] == "gpt-5"
    assert parsed["mcp_servers"]["docs"] == {"command": "npx", "args": ["-y", "docs-mcp"]}
    assert parsed["mcp_servers"]["botsting"] == {"command": "botsting", "args": ["mcp"]}

    assert connect.connect_agent("codex", scope=scope, project_dir=project, home_dir=home).status == "unchanged"

    with pytest.raises(connect.ConnectError, match="--force"):
        connect.connect_agent("codex", scope=scope, project_dir=project, home_dir=home, via_uvx=True)

    forced = connect.connect_agent("codex", scope=scope, project_dir=project, home_dir=home, via_uvx=True, force=True)
    assert forced.status == "written"
    parsed2 = tomllib.loads(target.read_text(encoding="utf-8"))
    assert parsed2["mcp_servers"]["docs"] == {"command": "npx", "args": ["-y", "docs-mcp"]}
    assert parsed2["mcp_servers"]["botsting"] == {"command": "uvx", "args": ["botsting", "mcp"]}


def test_connect_claude_user_scope_uses_cli_never_edits_claude_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()

    # Dry-run never spawns anything or writes ~/.claude.json.
    dry = connect.connect_agent("claude", scope="user", project_dir=project, home_dir=home, dry_run=True)
    assert dry.status == "dry_run" and "claude mcp add --scope user botsting -- botsting mcp" in dry.detail
    assert not (home / ".claude.json").exists()

    # When `claude` is absent, prints the command cleanly instead of editing ~/.claude.json.
    monkeypatch.setattr(connect.shutil, "which", lambda name: None)
    printed = connect.connect_agent("claude", scope="user", project_dir=project, home_dir=home)
    assert printed.status == "cli_print" and "claude mcp add --scope user botsting -- botsting mcp" in printed.detail
    assert not (home / ".claude.json").exists()

    # When `claude` is present, invokes `claude mcp add --scope user ...`.
    seen: list[list[str]] = []
    monkeypatch.setattr(connect.shutil, "which", lambda name: "/usr/bin/claude" if name == "claude" else None)

    def fake_run(argv, **kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "Added botsting\n", "")

    monkeypatch.setattr(connect.subprocess, "run", fake_run)
    added = connect.connect_agent("claude", scope="user", project_dir=project, home_dir=home)
    assert added.status == "cli_added"
    assert seen == [["/usr/bin/claude", "mcp", "add", "--scope", "user", "botsting", "--", "botsting", "mcp"]]
    assert not (home / ".claude.json").exists()


def test_connect_refuses_symlinks_and_malformed_configs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()

    # Malformed JSON and TOML are refused without clobbering.
    bad_json = project / ".cursor" / "mcp.json"
    bad_json.parent.mkdir()
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(connect.ConnectError, match="valid JSON"):
        connect.connect_agent("cursor", scope="project", project_dir=project, home_dir=home)
    assert bad_json.read_text(encoding="utf-8") == "{not valid json"

    bad_toml = project / ".codex" / "config.toml"
    bad_toml.parent.mkdir()
    bad_toml.write_text("[broken\n", encoding="utf-8")
    with pytest.raises(connect.ConnectError, match="valid TOML"):
        connect.connect_agent("codex", scope="project", project_dir=project, home_dir=home)
    assert bad_toml.read_text(encoding="utf-8") == "[broken\n"

    # Symlink refusal (real OS symlink when permitted, else deterministic lstat symlink mock).
    link_target = project / ".mcp.json"
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    try:
        link_target.symlink_to(outside)
    except OSError:
        real_lstat = os.lstat

        class _FakeLink:
            st_mode = stat.S_IFLNK | 0o777
            st_reparse_tag = 0

        def fake_lstat(path, *args, **kwargs):
            if Path(path) == link_target:
                return _FakeLink()
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(connect.os, "lstat", fake_lstat)

    with pytest.raises(connect.ConnectError, match="link"):
        connect.connect_agent("claude", scope="project", project_dir=project, home_dir=home)
    assert outside.read_text(encoding="utf-8") == "{}"


def test_cli_connect_print_config_dry_run_and_error_exit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["connect", "--print-config"]) == EXIT_OK
    out = capsys.readouterr().out
    for heading in ("## Claude Code", "## OpenAI Codex CLI", "## Cursor", "## Antigravity"):
        assert heading in out
    assert "botsting authorize" in out
    assert not (tmp_path / ".mcp.json").exists()
    assert not (tmp_path / "botsting.authorizations.json").exists()

    assert main(["connect", "--agent", "cursor", "--dry-run"]) == EXIT_OK
    dry_out = capsys.readouterr().out
    assert "dry_run" in dry_out and not (tmp_path / ".cursor" / "mcp.json").exists()

    # Malformed file returns EXIT_FAILED.
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text("[]", encoding="utf-8")
    assert main(["connect", "--agent", "cursor"]) == EXIT_FAILED
    assert "JSON object" in capsys.readouterr().err
