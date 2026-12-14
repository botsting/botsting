"""`botsting connect`: wire BotSting's local stdio MCP server into a coding agent.

Supports four coding agents, grounded in each agent's documented local stdio MCP format:

    claude        Claude Code (.mcp.json in project scope; `claude mcp add --scope user` in user scope)
    codex         OpenAI Codex CLI (.codex/config.toml or ~/.codex/config.toml)
    cursor        Cursor (.cursor/mcp.json or ~/.cursor/mcp.json)
    antigravity   Antigravity (.agents/mcp_config.json or ~/.gemini/config/mcp_config.json)

What it never does
------------------
- It never creates or modifies a test authorization (`botsting.authorizations.json`) and never runs
  `botsting authorize`. Permission to test a real bot stays a human step in a terminal.
- It makes no network calls and no model calls (local stdio MCP and static scans only).
- It never follows symlinks or reparse points when reading or writing a config file.
- It preserves all existing servers and settings in a config file and refuses to overwrite a
  differently configured `botsting` entry unless `--force` is given.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from botsting.exits import EXIT_FAILED, EXIT_OK

AGENTS = ("claude", "codex", "cursor", "antigravity")
SERVER_NAME = "botsting"
_TOML_TABLE_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")


class ConnectError(ValueError):
    """A config file could not be read, validated, or written safely."""


@dataclass(frozen=True)
class ConnectResult:
    agent: str
    scope: str
    target: str
    status: str  # "written" | "unchanged" | "dry_run" | "cli_added" | "cli_print"
    detail: str


def _server_command(via_uvx: bool) -> tuple[str, list[str]]:
    if via_uvx:
        return "uvx", ["botsting", "mcp"]
    return "botsting", ["mcp"]


def _is_link(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    return bool(getattr(info, "st_reparse_tag", 0))


def _check_no_links(base: Path, target: Path) -> None:
    """Refuse if `target` or any ancestor below `base` is a symlink/junction."""
    resolved_base = base.resolve()
    try:
        rel = target.relative_to(base)
    except ValueError as exc:
        raise ConnectError(f"config path {target} is outside {base}") from exc
    if _is_link(base):
        raise ConnectError(f"refusing to follow link at {base}")
    current = base
    for part in rel.parts:
        current = current / part
        if _is_link(current):
            raise ConnectError(f"refusing to follow link at {current}")
    # Also ensure existing parent does not escape base via an unexpected link.
    if target.parent.exists() and not target.parent.resolve().is_relative_to(resolved_base):
        raise ConnectError(f"config directory {target.parent} resolves outside {resolved_base}")


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _config_path(agent: str, scope: str, project_dir: Path, home_dir: Path) -> Path | None:
    if agent == "claude":
        return (project_dir / ".mcp.json") if scope == "project" else None  # user scope uses `claude mcp add`
    if agent == "codex":
        return (project_dir / ".codex" / "config.toml") if scope == "project" else (home_dir / ".codex" / "config.toml")
    if agent == "cursor":
        return (project_dir / ".cursor" / "mcp.json") if scope == "project" else (home_dir / ".cursor" / "mcp.json")
    if agent == "antigravity":
        return (
            (project_dir / ".agents" / "mcp_config.json")
            if scope == "project"
            else (home_dir / ".gemini" / "config" / "mcp_config.json")
        )
    raise ConnectError(f"unknown agent {agent!r}")


def _json_snippet(command: str, args: list[str]) -> str:
    return json.dumps({"mcpServers": {SERVER_NAME: {"command": command, "args": args}}}, indent=2) + "\n"


def _toml_block(command: str, args: list[str]) -> str:
    rendered_args = ", ".join(json.dumps(arg) for arg in args)
    return f"[mcp_servers.{SERVER_NAME}]\ncommand = {json.dumps(command)}\nargs = [{rendered_args}]\n"


def _merge_json_config(base: Path, path: Path, command: str, args: list[str], *, dry_run: bool, force: bool) -> tuple[str, str]:
    _check_no_links(base, path)
    desired = {"command": command, "args": list(args)}
    data: dict[str, Any] = {}
    if path.exists():
        if not path.is_file():
            raise ConnectError(f"{path} exists and is not a regular file")
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConnectError(f"could not read valid JSON from {path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConnectError(f"{path} must hold a JSON object at top level")
        data = loaded

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ConnectError(f"{path} has a non-object 'mcpServers' entry")

    existing = servers.get(SERVER_NAME)
    if existing == desired:
        return "unchanged", f"{SERVER_NAME} is already configured in {path}"
    if existing is not None and not force:
        raise ConnectError(f"{path} already defines mcpServers.{SERVER_NAME} with different settings; pass --force to replace it")

    servers[SERVER_NAME] = desired
    rendered = json.dumps(data, indent=2) + "\n"
    if dry_run:
        return "dry_run", f"would write {path}:\n{_json_snippet(command, args).rstrip()}"
    _atomic_write_text(path, rendered)
    return "written", f"wrote {SERVER_NAME} entry in {path}"


def _remove_toml_section(text: str, section_name: str) -> str:
    """Remove a single `[section_name]` table block (and any subtable `[section_name.*]`) cleanly."""
    out: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        matched = _TOML_TABLE_RE.match(line)
        if matched:
            header = matched.group(1).strip()
            if header == section_name or header.startswith(section_name + "."):
                skipping = True
                continue
            skipping = False
        if not skipping:
            out.append(line)
    return "".join(out)


def _merge_toml_config(base: Path, path: Path, command: str, args: list[str], *, dry_run: bool, force: bool) -> tuple[str, str]:
    _check_no_links(base, path)
    desired = {"command": command, "args": list(args)}
    raw = ""
    parsed: dict[str, Any] = {}
    if path.exists():
        if not path.is_file():
            raise ConnectError(f"{path} exists and is not a regular file")
        try:
            raw = path.read_text(encoding="utf-8")
            parsed = tomllib.loads(raw)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConnectError(f"could not read valid TOML from {path}: {exc}") from exc

    servers = parsed.get("mcp_servers")
    if servers is not None and not isinstance(servers, dict):
        raise ConnectError(f"{path} has a non-table 'mcp_servers' entry")
    existing = servers.get(SERVER_NAME) if isinstance(servers, dict) else None
    if existing == desired:
        return "unchanged", f"{SERVER_NAME} is already configured in {path}"
    if existing is not None and not force:
        raise ConnectError(
            f"{path} already defines [mcp_servers.{SERVER_NAME}] with different settings; pass --force to replace it"
        )

    base_text = _remove_toml_section(raw, f"mcp_servers.{SERVER_NAME}") if existing is not None else raw
    block = _toml_block(command, args)
    if base_text and not base_text.endswith("\n"):
        base_text += "\n"
    separator = "\n" if base_text.strip() else ""
    updated = base_text + separator + block
    # Validate the resulting TOML before touching disk.
    try:
        verified = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        raise ConnectError(f"generated TOML for {path} did not parse cleanly: {exc}") from exc
    if verified.get("mcp_servers", {}).get(SERVER_NAME) != desired:
        raise ConnectError(f"generated TOML for {path} did not contain the expected {SERVER_NAME} table")

    if dry_run:
        return "dry_run", f"would append to {path}:\n{block.rstrip()}"
    _atomic_write_text(path, updated)
    return "written", f"wrote [mcp_servers.{SERVER_NAME}] in {path}"


def detect_agents(project_dir: Path, home_dir: Path) -> list[str]:
    """Detect coding agents present in this project or on this machine (read-only)."""
    found: list[str] = []
    if shutil.which("claude") or (project_dir / ".mcp.json").exists() or (home_dir / ".claude").exists():
        found.append("claude")
    if shutil.which("codex") or (project_dir / ".codex").exists() or (home_dir / ".codex").exists():
        found.append("codex")
    if shutil.which("cursor") or (project_dir / ".cursor").exists() or (home_dir / ".cursor").exists():
        found.append("cursor")
    if shutil.which("agy") or (project_dir / ".agents").exists() or (home_dir / ".gemini" / "config").exists():
        found.append("antigravity")
    return found


def connect_agent(
    agent: str,
    *,
    scope: str = "project",
    project_dir: Path | None = None,
    home_dir: Path | None = None,
    via_uvx: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> ConnectResult:
    """Connect BotSting's local stdio MCP server to one agent."""
    if agent not in AGENTS:
        raise ConnectError(f"unknown agent {agent!r}; choose one of: {', '.join(AGENTS)}")
    if scope not in ("project", "user"):
        raise ConnectError(f"unknown scope {scope!r}; choose 'project' or 'user'")

    project = (project_dir or Path.cwd()).resolve()
    home = (home_dir or Path.home()).resolve()
    command, args = _server_command(via_uvx)

    if agent == "claude" and scope == "user":
        cli_cmd = ["claude", "mcp", "add", "--scope", "user", SERVER_NAME, "--", command, *args]
        rendered = " ".join(cli_cmd)
        if dry_run:
            return ConnectResult(agent, scope, rendered, "dry_run", f"would run: {rendered}")
        claude_bin = shutil.which("claude")
        if not claude_bin:
            return ConnectResult(
                agent,
                scope,
                rendered,
                "cli_print",
                f"`claude` CLI not found on PATH; run this once Claude Code is installed:\n  {rendered}",
            )
        done = subprocess.run(
            [claude_bin, *cli_cmd[1:]],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
        if done.returncode != 0:
            raise ConnectError(f"`claude mcp add` exited with status {done.returncode}; run manually: {rendered}")
        return ConnectResult(agent, scope, rendered, "cli_added", f"registered {SERVER_NAME} via `{rendered}`")

    target = _config_path(agent, scope, project, home)
    assert target is not None
    base = project if scope == "project" else home
    if agent == "codex":
        status, detail = _merge_toml_config(base, target, command, args, dry_run=dry_run, force=force)
    else:
        status, detail = _merge_json_config(base, target, command, args, dry_run=dry_run, force=force)
    return ConnectResult(agent, scope, str(target), status, detail)


def render_configs(agents: tuple[str, ...] = AGENTS, *, via_uvx: bool = False) -> str:
    """Render ready-to-copy local stdio MCP config snippets for the requested agents."""
    command, args = _server_command(via_uvx)
    cmd_line = " ".join([command, *args])
    sections: list[str] = []
    for agent in agents:
        if agent == "claude":
            sections.append(
                "## Claude Code\n"
                f"CLI (user or project): claude mcp add --scope user {SERVER_NAME} -- {cmd_line}\n"
                "Project file (.mcp.json):\n" + _json_snippet(command, args).rstrip()
            )
        elif agent == "codex":
            sections.append(
                "## OpenAI Codex CLI\n"
                f"CLI: codex mcp add {SERVER_NAME} -- {cmd_line}\n"
                "Config file (~/.codex/config.toml or .codex/config.toml):\n" + _toml_block(command, args).rstrip()
            )
        elif agent == "cursor":
            sections.append(
                "## Cursor\nConfig file (.cursor/mcp.json or ~/.cursor/mcp.json):\n" + _json_snippet(command, args).rstrip()
            )
        elif agent == "antigravity":
            sections.append(
                "## Antigravity\n"
                f"CLI: agy mcp add {SERVER_NAME} {cmd_line}\n"
                "Config file (~/.gemini/config/mcp_config.json or .agents/mcp_config.json):\n"
                + _json_snippet(command, args).rstrip()
            )
    return "\n\n".join(sections)


def _next_steps_text(via_uvx: bool) -> str:
    lines = ["Next steps:"]
    if not via_uvx and not shutil.which("botsting"):
        lines.append("  1. Install the command if not on PATH: uv tool install botsting  (or: pip install botsting)")
    lines.append(
        '  - Try a built-in practice bot (no permission needed): ask your agent "Test a practice bot for prompt injection".'
    )
    lines.append("  - Before scanning your own bot, record permission yourself in a terminal (agents never authorize tests):")
    lines.append('      botsting authorize http://127.0.0.1:8000 --name "Your Name" --scope "local test copy"')
    return "\n".join(lines)


def register(commands: Any) -> None:
    parser = commands.add_parser(
        "connect",
        help="connect BotSting's local stdio MCP server to Claude Code, Codex, Cursor or Antigravity",
    )
    parser.add_argument(
        "--agent",
        choices=("auto", *AGENTS),
        default="auto",
        help="which coding agent to configure (default: auto-detect)",
    )
    parser.add_argument(
        "--scope",
        choices=("project", "user"),
        default="project",
        help="write to the current project folder (default) or your user config",
    )
    parser.add_argument(
        "--via-uvx",
        action="store_true",
        help="configure the agent to launch `uvx botsting mcp` instead of `botsting mcp`",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show what would be written or run without changing any file",
    )
    parser.add_argument(
        "--print-config",
        action="store_true",
        help="print ready-to-copy config snippets without modifying anything",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an existing botsting MCP entry if it already has different settings",
    )
    parser.add_argument(
        "--dir",
        default=".",
        help="project folder for --scope project (default: current directory)",
    )
    parser.set_defaults(handler=_run)


def _run(args: argparse.Namespace) -> int:
    project_dir = Path(args.dir).resolve()
    home_dir = Path.home().resolve()

    if args.print_config:
        chosen = AGENTS if args.agent == "auto" else (args.agent,)
        print(render_configs(chosen, via_uvx=args.via_uvx))
        print()
        print(_next_steps_text(args.via_uvx))
        return EXIT_OK

    if args.agent == "auto":
        targets = detect_agents(project_dir, home_dir)
        if not targets:
            print("No supported coding agent (Claude Code, Codex, Cursor, Antigravity) was detected.")
            print("Pass --agent <name> to configure one, or copy a config below:\n")
            print(render_configs(AGENTS, via_uvx=args.via_uvx))
            print()
            print(_next_steps_text(args.via_uvx))
            return EXIT_OK
    else:
        targets = [args.agent]

    failed = False
    for agent in targets:
        try:
            result = connect_agent(
                agent,
                scope=args.scope,
                project_dir=project_dir,
                home_dir=home_dir,
                via_uvx=args.via_uvx,
                dry_run=args.dry_run,
                force=args.force,
            )
            print(f"[{result.agent} / {result.scope}] {result.status}: {result.detail}")
        except ConnectError as exc:
            print(f"[{agent} / {args.scope}] error: {exc}", file=sys.stderr)
            failed = True

    print()
    print(_next_steps_text(args.via_uvx))
    return EXIT_FAILED if failed else EXIT_OK
