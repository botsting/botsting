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


def test_codex_force_preserves_array_of_tables_after_botsting_and_refuses_lossy_layouts(tmp_path: Path) -> None:
    """M1 regression: [[skills.config]] after [mcp_servers.botsting] is preserved on --force, and any
    uneditable TOML layout whose rewrite would alter anything outside mcp_servers.botsting is refused untouched."""
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()
    target = project / ".codex" / "config.toml"
    target.parent.mkdir(parents=True)

    # Exact reviewer counterexample: [[skills.config]] directly after [mcp_servers.botsting].
    original = (
        "[mcp_servers.botsting]\n"
        'command = "old-botsting"\n'
        'args = ["mcp"]\n'
        "\n"
        "[[skills.config]]\n"
        'path = "/home/user/.agents/skills/example/SKILL.md"\n'
        "enabled = false\n"
    )
    target.write_text(original, encoding="utf-8")

    res = connect.connect_agent("codex", scope="project", project_dir=project, home_dir=home, force=True)
    assert res.status == "written"
    parsed = tomllib.loads(target.read_text(encoding="utf-8"))
    assert parsed["mcp_servers"]["botsting"] == {"command": "botsting", "args": ["mcp"]}
    assert parsed["skills"]["config"] == [{"path": "/home/user/.agents/skills/example/SKILL.md", "enabled": False}]

    # Unsupported inline/multiline layouts where line-based removal would alter or corrupt unrelated settings ->
    # refused, original left byte-for-byte identical.
    inline_original = (
        "[mcp_servers]\n"
        'other = { command = "npx", args = ["-y", "other"] }\n'
        'botsting = { command = "old-botsting", args = ["mcp"] }\n'
    )
    target.write_text(inline_original, encoding="utf-8")
    with pytest.raises(connect.ConnectError, match="could not|did not parse|change settings other than"):
        connect.connect_agent("codex", scope="project", project_dir=project, home_dir=home, force=True)
    assert target.read_text(encoding="utf-8") == inline_original

    multiline_original = '[mcp_servers.botsting]\ncommand = "old-botsting"\nargs = ["mcp"]\nnote = """\n[unrelated]\n"""\n'
    target.write_text(multiline_original, encoding="utf-8")
    with pytest.raises(connect.ConnectError, match="could not|did not parse|change settings other than"):
        connect.connect_agent("codex", scope="project", project_dir=project, home_dir=home, force=True)
    assert target.read_text(encoding="utf-8") == multiline_original


def _windows_dacl_sddl(path: Path) -> str:
    """Read a file's DACL as a locale-independent SDDL string on Windows."""
    import ctypes
    import ctypes.wintypes as wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(str(path), 1, 0x4, None, None, None, None, ctypes.byref(sd))
    assert rc == 0, f"GetNamedSecurityInfoW failed: {rc}"
    try:
        out = ctypes.c_void_p()
        ok = advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x4, ctypes.byref(out), None)
        assert ok
        try:
            return ctypes.wstring_at(out.value)
        finally:
            kernel32.LocalFree(out)
    finally:
        kernel32.LocalFree(sd)


def test_atomic_write_preserves_restricted_permissions_and_creates_private_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M2 regression: replacing an existing credential-bearing config creates the sibling temp file privately
    BEFORE writing content and preserves the target's restrictive access controls (DACL on Windows, mode on POSIX)."""
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()
    cursor_dir = project / ".cursor"
    cursor_dir.mkdir()
    target = cursor_dir / "mcp.json"
    secret_payload = {
        "mcpServers": {"private-db": {"command": "node", "args": ["db.js"], "env": {"DB_TOKEN": "top-secret-token"}}}
    }
    target.write_text(json.dumps(secret_payload), encoding="utf-8")

    if os.name == "nt":
        # Grant broad read (`Users:(OI)(CI)R`) on the parent folder, then restrict ONLY the existing config file
        # to the current user + SYSTEM with inheritance disabled (`icacls /inheritance:r`).
        sid = connect._windows_current_user_sid()
        r1 = subprocess.run(
            ["icacls", str(cursor_dir), "/grant", "*S-1-5-32-545:(OI)(CI)R"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r1.returncode == 0, r1.stderr or r1.stdout
        r2 = subprocess.run(
            ["icacls", str(target), "/inheritance:r", "/grant:r", f"*{sid}:F", "*S-1-5-18:F"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r2.returncode == 0, r2.stderr or r2.stdout

        # Spy on _create_private_temp to verify the temp file's DACL is ALREADY protected (D:P, no BU/S-1-5-32-545)
        # immediately at creation, before any bytes are written.
        real_create = connect._create_private_temp
        temp_sddls: list[str] = []

        def spy_create(path: Path) -> tuple[int, Path]:
            fd, tmp = real_create(path)
            temp_sddls.append(_windows_dacl_sddl(tmp))
            return fd, tmp

        monkeypatch.setattr(connect, "_create_private_temp", spy_create)

        res = connect.connect_agent("cursor", scope="project", project_dir=project, home_dir=home)
        assert res.status == "written"
        assert len(temp_sddls) == 1
        # Neither the temp file at creation nor the final replaced file may inherit ACEs (ID) or Users (BU / S-1-5-32-545).
        # Windows SDDL abbreviates the built-in Local Administrator SID (RID -500, used on CI runners) as `LA`.
        for sddl in (temp_sddls[0], _windows_dacl_sddl(target)):
            dacl_flags = sddl.split("(", 1)[0]
            assert dacl_flags.startswith("D:") and "P" in dacl_flags, sddl
            assert ";ID;" not in sddl and ";BU)" not in sddl and "S-1-5-32-545" not in sddl, sddl
            assert sid in sddl or (sid.endswith("-500") and ";LA)" in sddl), sddl
    else:
        os.chmod(cursor_dir, 0o755)
        os.chmod(target, 0o600)
        real_create = connect._create_private_temp
        temp_modes: list[int] = []

        def spy_create(path: Path) -> tuple[int, Path]:
            fd, tmp = real_create(path)
            temp_modes.append(stat.S_IMODE(os.lstat(tmp).st_mode))
            return fd, tmp

        monkeypatch.setattr(connect, "_create_private_temp", spy_create)
        res = connect.connect_agent("cursor", scope="project", project_dir=project, home_dir=home)
        assert res.status == "written"
        assert temp_modes == [0o600]
        assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600

    loaded = json.loads(target.read_text(encoding="utf-8"))
    assert loaded["mcpServers"]["private-db"]["env"]["DB_TOKEN"] == "top-secret-token"
    assert loaded["mcpServers"]["botsting"] == {"command": "botsting", "args": ["mcp"]}


def test_codex_first_use_missing_file_and_existing_file_without_mcp_servers(tmp_path: Path) -> None:
    """R1 regression: first-use Codex connect succeeds both when config.toml does not exist yet and when an
    existing config.toml has settings (e.g. model = ...) but no [mcp_servers] table."""
    project = tmp_path / "proj"
    home = tmp_path / "home"
    project.mkdir()
    home.mkdir()

    # 1. Brand-new missing project config.toml.
    res_new = connect.connect_agent("codex", scope="project", project_dir=project, home_dir=home)
    assert res_new.status == "written"
    new_file = project / ".codex" / "config.toml"
    assert tomllib.loads(new_file.read_text(encoding="utf-8")) == {
        "mcp_servers": {"botsting": {"command": "botsting", "args": ["mcp"]}}
    }

    # 2. Existing user config.toml without any mcp_servers container (only unrelated settings + [[skills.config]]).
    user_file = home / ".codex" / "config.toml"
    user_file.parent.mkdir(parents=True)
    user_file.write_text(
        'model = "gpt-5"\n\n[[skills.config]]\npath = "/home/user/.agents/skills/example/SKILL.md"\nenabled = false\n',
        encoding="utf-8",
    )
    res_existing = connect.connect_agent("codex", scope="user", project_dir=project, home_dir=home)
    assert res_existing.status == "written"
    parsed = tomllib.loads(user_file.read_text(encoding="utf-8"))
    assert parsed["model"] == "gpt-5"
    assert parsed["skills"]["config"] == [{"path": "/home/user/.agents/skills/example/SKILL.md", "enabled": False}]
    assert parsed["mcp_servers"]["botsting"] == {"command": "botsting", "args": ["mcp"]}


def test_posix_copy_protection_does_not_expose_group_mode_to_different_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R2 regression: when a POSIX temp file has a different group than a 0640 source (e.g., setgid developers
    directory vs user:credential-readers), _copy_protection either preserves the original group before chmod or
    keeps group bits cleared (0600) rather than granting the different group read access."""
    source = tmp_path / "mcp.json"
    target = tmp_path / ".mcp.json.tmp"
    source.write_text("{}", encoding="utf-8")
    target.write_text("{}", encoding="utf-8")

    class _Stat:
        def __init__(self, mode: int, gid: int) -> None:
            self.st_mode = stat.S_IFREG | mode
            self.st_gid = gid

    # Compare normalized absolute path keys recorded before monkeypatching `os.name`.
    source_key = os.path.normcase(os.path.abspath(source))
    target_key = os.path.normcase(os.path.abspath(target))

    def which(p: Path) -> str:
        key = os.path.normcase(os.path.abspath(os.fspath(p)))
        if key == source_key:
            return "source"
        if key == target_key:
            return "target"
        raise AssertionError(f"lstat/chown/chmod called on an unexpected path: {p!r}")

    monkeypatch.setattr(connect.os, "name", "posix")

    # Case 1: chown fails (unprivileged user cannot chgrp back to credential-readers) -> group bits cleared (0600).
    case1_events: list[tuple[str, int]] = []

    def fail_chown(p: Path, u: int, g: int) -> None:
        assert which(p) == "target" and u == -1
        case1_events.append(("chown_attempt", g))
        raise PermissionError("EPERM")

    monkeypatch.setattr(connect.os, "lstat", lambda p: _Stat(0o640, 2001) if which(p) == "source" else _Stat(0o600, 3002))
    monkeypatch.setattr(connect.os, "chown", fail_chown, raising=False)
    monkeypatch.setattr(connect.os, "chmod", lambda p, m: case1_events.append(("chmod", m)))
    connect._copy_protection(source, target)
    assert case1_events == [("chown_attempt", 2001), ("chmod", 0o600)]

    # Case 2: chown succeeds (restores gid 2001 before chmod) -> 0640 preserved only after group matches.
    events: list[tuple[str, int]] = []
    target_gid = {"val": 3002}

    def fake_lstat(p: Path) -> _Stat:
        return _Stat(0o640, 2001) if which(p) == "source" else _Stat(0o600, target_gid["val"])

    def fake_chown(p: Path, u: int, g: int) -> None:
        assert which(p) == "target" and u == -1 and g == 2001
        target_gid["val"] = g
        events.append(("chown", g))

    def fake_chmod(p: Path, m: int) -> None:
        assert which(p) == "target"
        events.append(("chmod", m))

    monkeypatch.setattr(connect.os, "lstat", fake_lstat)
    monkeypatch.setattr(connect.os, "chown", fake_chown, raising=False)
    monkeypatch.setattr(connect.os, "chmod", fake_chmod)
    connect._copy_protection(source, target)
    assert events == [("chown", 2001), ("chmod", 0o640)]


def test_printed_authorization_examples_parse_without_running_them():
    import shlex

    from botsting.cli import build_parser

    parser = build_parser()
    examples = [connect._next_steps_text(False)]
    for agent in ("codex", "cursor", "antigravity"):
        examples.append((REPO_ROOT / "integrations" / agent / "README.md").read_text(encoding="utf-8"))
    for example in examples:
        line = next(line.strip() for line in example.splitlines() if line.strip().startswith("botsting authorize "))
        args = parser.parse_args(shlex.split(line)[1:])
        assert args.by and args.scope and args.environment == "test" and args.origin == "http://127.0.0.1:8000"
