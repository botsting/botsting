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
import contextlib
import json
import os
import re
import secrets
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
_TOML_TABLE_RE = re.compile(r"^\s*(\[{1,2}[^\]]+\]{1,2})\s*(?:#.*)?$")


class ConnectError(ValueError):
    """A config file could not be read, validated, or written safely."""


class ConfigConflict(ConnectError):
    """The editor already has a different BotSting entry."""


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


def _windows_current_user_sid() -> str:
    """The current user's SID as a string, looked up from the process token."""
    import ctypes
    import ctypes.wintypes as wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        raise ConnectError("could not open the current process token")
    try:
        size = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        if size.value == 0:
            raise ConnectError("could not query the current user token size")
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise ConnectError("could not read the current user from the process token")
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        raw_text = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(raw_text)):
            raise ConnectError("could not render the current user's identifier")
        try:
            rendered = ctypes.wstring_at(raw_text.value)
            if not rendered:
                raise ConnectError("current user's identifier was empty")
            return rendered
        finally:
            kernel32.LocalFree(raw_text)
    finally:
        kernel32.CloseHandle(token)


def _windows_current_user_only_descriptor() -> Any:
    """A Windows security descriptor granting only the current user (and SYSTEM) access, with DACL inheritance
    disabled (`D:P`). Used at file CREATION so a temporary file is never readable by others even before content is
    written. Caller frees the returned pointer with `kernel32.LocalFree`."""
    import ctypes
    import ctypes.wintypes as wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    descriptor = ctypes.c_void_p()
    sid = _windows_current_user_sid()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f"D:P(A;;FA;;;{sid})(A;;FA;;;SY)", 1, ctypes.byref(descriptor), None
    ):
        raise ConnectError("could not build a private security descriptor for the temporary file")
    return descriptor


def _create_private_temp(path: Path) -> tuple[int, Path]:
    """Create an empty temporary file beside `path` that NO other user can read, before anything is written into it.

    POSIX: opened with mode 0600 (owner read/write only).
    Windows: created through CreateFileW with a protected (`D:P`) security descriptor granting only the current user
    and SYSTEM. Mode bits do not restrict Windows ACLs (a fresh file otherwise inherits its folder's access list),
    so creating the temporary file privately is required to prevent exposing existing credentials.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        os.chmod(name, 0o600)
        return fd, Path(name)

    import ctypes
    import ctypes.wintypes as wintypes
    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    GENERIC_WRITE = 0x40000000
    CREATE_NEW = 1
    FILE_ATTRIBUTE_NORMAL = 0x80
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    descriptor = _windows_current_user_only_descriptor()

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    try:
        attributes = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), descriptor, False)
        for _ in range(100):
            name = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
            handle = kernel32.CreateFileW(
                str(name), GENERIC_WRITE, 0, ctypes.byref(attributes), CREATE_NEW, FILE_ATTRIBUTE_NORMAL, None
            )
            if handle not in (None, INVALID_HANDLE_VALUE):
                fd = msvcrt.open_osfhandle(handle, os.O_WRONLY)
                return fd, name
            error = ctypes.get_last_error()
            if error not in (80, 183):  # ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS: try another name
                raise ConnectError(f"could not create a private temporary file beside {path} (Windows error {error})")
    finally:
        kernel32.LocalFree(descriptor)
    raise ConnectError("could not find a free temporary file name")


def _copy_protection(source: Path, target: Path) -> None:
    """Give `target` the same access restrictions as `source`, so replacing `source` does not widen access.

    POSIX: copy regular permission bits (0o777 mask); if the temp file's group differs from `source` (for example
    inside a setgid directory) and `source` has group permissions, try preserving `source`'s group via `os.chown`
    first, and if that is not permitted keep group bits cleared rather than exposing `source` to a different group.
    Windows: copy the source file's DACL and its protected/unprotected inheritance bit onto the target."""
    if os.name != "nt":
        src_info = os.lstat(source)
        dst_info = os.lstat(target)
        mode = stat.S_IMODE(src_info.st_mode) & 0o777
        if src_info.st_gid != dst_info.st_gid and (mode & 0o070):
            preserved_group = False
            chown = getattr(os, "chown", None)
            if callable(chown):
                try:
                    chown(target, -1, src_info.st_gid)
                    preserved_group = os.lstat(target).st_gid == src_info.st_gid
                except OSError:
                    preserved_group = False
            if not preserved_group:
                mode &= ~0o070
        os.chmod(target, mode)
        return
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
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
    SE_DACL_PROTECTED = 0x1000

    dacl = ctypes.c_void_p()
    sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(
        str(source), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, ctypes.byref(dacl), None, ctypes.byref(sd)
    )
    if rc != 0:
        raise ConnectError(f"could not read the access list of {source} (Windows error {rc})")
    try:
        control = wintypes.WORD(0)
        revision = wintypes.DWORD(0)
        if not advapi32.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(revision)):
            raise ConnectError(f"could not read security descriptor flags of {source}")
        flags = DACL_SECURITY_INFORMATION | (
            PROTECTED_DACL_SECURITY_INFORMATION if (control.value & SE_DACL_PROTECTED) else UNPROTECTED_DACL_SECURITY_INFORMATION
        )
        rc = advapi32.SetNamedSecurityInfoW(str(target), SE_FILE_OBJECT, flags, None, None, dacl, None)
        if rc != 0:
            raise ConnectError(f"could not apply the access list of {source} to the new file (Windows error {rc})")
    finally:
        if sd.value:
            kernel32.LocalFree(sd)


def _atomic_write_text(path: Path, text: str, *, existed: bool) -> None:
    """Replace `path` with `text` without ever exposing existing content more widely than it already is.

    Order matters and is the whole point: (1) create an empty temporary file that no other user can read,
    (2) write the content while the temporary file is strictly private, (3) if `path` exists, copy its exact
    access restrictions onto the temporary file (preserving a protected DACL without re-enabling inheritance),
    (4) move it over `path`. If any step fails, the temporary file is closed and removed and the original is
    untouched."""
    fd, tmp = _create_private_temp(path)
    fd_closed = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd_closed = True
            handle.write(text)
        if existed:
            _copy_protection(path, tmp)
        os.replace(tmp, path)
    except Exception:
        if not fd_closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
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
    existed = path.exists()
    if existed:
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
        raise ConfigConflict(f"{path} already defines mcpServers.{SERVER_NAME} with different settings; pass --force to replace it")

    servers[SERVER_NAME] = desired
    rendered = json.dumps(data, indent=2) + "\n"
    if dry_run:
        return "dry_run", f"would write {path}:\n{_json_snippet(command, args).rstrip()}"
    _atomic_write_text(path, rendered, existed=existed)
    return "written", f"wrote {SERVER_NAME} entry in {path}"


def _remove_toml_section(text: str, section_name: str) -> str:
    """Remove one `[section]` table (and its `[section.*]` subtables) from TOML text.

    ANY table header ends a skip, including an array-of-tables header `[[...]]`: before, such a header after our
    table let the skip run on and delete the rest of the file. This edit is only used to produce a candidate;
    `_toml_preserved_outside` decides whether the candidate may be written, so a layout this cannot handle
    correctly is refused rather than written wrongly."""
    out: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        matched = _TOML_TABLE_RE.match(line)
        if matched:
            header = matched.group(1).strip()  # e.g. "[mcp_servers.botsting]", "[mcp_servers.botsting.env]", "[[skills.config]]"
            inner = header.strip("[]")
            is_ours = inner == section_name or inner.startswith(section_name + ".")
            skipping = is_ours
            if is_ours:
                continue
        if not skipping:
            out.append(line)
    return "".join(out)


def _toml_preserved_outside(original: dict[str, Any], candidate: dict[str, Any]) -> bool:
    """Whether `candidate` equals `original` in every setting except our own table.

    Both are parsed documents. Removing `mcp_servers.<SERVER_NAME>` from both must leave identical documents,
    except that adding `[mcp_servers.botsting]` to a file that had no `mcp_servers` table at all leaves an empty
    `mcp_servers: {}` container in `candidate` after removal; only that permitted empty-container effect is normalized."""

    def reduced(doc: dict[str, Any], *, drop_empty_container: bool = False) -> dict[str, Any]:
        copy = dict(doc)
        servers = copy.get("mcp_servers")
        if isinstance(servers, dict):
            servers = dict(servers)
            servers.pop(SERVER_NAME, None)
            if drop_empty_container and not servers:
                copy.pop("mcp_servers", None)
            else:
                copy["mcp_servers"] = servers
        return copy

    had_container = "mcp_servers" in original
    return reduced(original) == reduced(candidate, drop_empty_container=not had_container)


def _merge_toml_config(base: Path, path: Path, command: str, args: list[str], *, dry_run: bool, force: bool) -> tuple[str, str]:
    _check_no_links(base, path)
    desired = {"command": command, "args": list(args)}
    raw = ""
    parsed: dict[str, Any] = {}
    existed = path.exists()
    if existed:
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
        raise ConfigConflict(
            f"{path} already defines [mcp_servers.{SERVER_NAME}] with different settings; pass --force to replace it"
        )

    # Build the candidate, then PROVE nothing outside the BotSting table changed before it may be written.
    # The strip-and-append edit below is only a way to produce a candidate; it is never trusted on its own
    # (a `[[array.of.tables]]` header after our table once made it delete everything that followed).
    base_text = _remove_toml_section(raw, f"mcp_servers.{SERVER_NAME}") if existing is not None else raw
    block = _toml_block(command, args)
    if base_text and not base_text.endswith("\n"):
        base_text += "\n"
    separator = "\n" if base_text.strip() else ""
    updated = base_text + separator + block
    try:
        verified = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        raise ConnectError(f"generated TOML for {path} did not parse cleanly: {exc}") from exc
    if verified.get("mcp_servers", {}).get(SERVER_NAME) != desired:
        raise ConnectError(f"generated TOML for {path} did not contain the expected {SERVER_NAME} table")
    if not _toml_preserved_outside(parsed, verified):
        raise ConnectError(
            f"refusing to rewrite {path}: the edit would change settings other than [mcp_servers.{SERVER_NAME}] "
            "(a layout this tool cannot edit safely). Nothing was written. Replace that table by hand with:\n" + block.rstrip()
        )

    if dry_run:
        return "dry_run", f"would append to {path}:\n{block.rstrip()}"
    _atomic_write_text(path, updated, existed=existed)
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
    lines.append('      botsting authorize http://127.0.0.1:8000 --by "Your Name" --scope "local test copy" --environment test')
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
