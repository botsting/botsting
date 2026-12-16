"""Read-only onboarding for the local BotSting editor integration."""

import argparse
import json
import shutil
import sys
from html import escape
from pathlib import Path
from typing import Any

from botsting import __version__
from botsting.connect import AGENTS, ConfigConflict, _config_path, connect_agent, detect_agents
from botsting.exits import EXIT_CHECK_FAILED, EXIT_FAILED, EXIT_OK

SCHEMA = "botsting.setup.v1"
STATES = ("configured", "create", "update", "custom", "invalid")
SCOPE = "Project settings only. Editor access, permissions and server connectivity are untested."
HINTS = {
    "codex": "Codex may ignore untrusted projects. Review project trust, then run: codex mcp get botsting",
    "claude": "Claude Code may need project approval. Check with: claude mcp get botsting",
}
PATH_ERROR = "Missing botsting on PATH. Activate your environment or install the CLI before connecting."


def register(commands: Any) -> None:
    parser = commands.add_parser("setup", help="preview local editor setup offline, without writing files")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--agent", choices=AGENTS, help="check one editor (default: detect likely editors)")
    group.add_argument("--all", action="store_true", help="check all four project formats")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text", help="report on stdout")
    parser.add_argument("--baseline", type=Path, help="compare with a previous setup JSON report")
    parser.add_argument("--strict", action="store_true", help="return 1 for incomplete setup or changed status")
    parser.set_defaults(handler=_run)


def _check(agent: str, project: Path) -> dict[str, str]:
    path = _config_path(agent, "project", project, Path.home())
    assert path is not None
    try:
        result = connect_agent(agent, project_dir=project, dry_run=True)
        if result.status == "unchanged":
            state = "configured"
            hint = HINTS.get(agent, "Restart the editor and check its MCP server list for botsting.")
        else:
            state = "update" if path.exists() else "create"
            hint = (
                f"{state.title()} this file to let the editor start 'botsting mcp' when approved.\n"
                f"botsting connect --agent {agent} --scope project\nbotsting setup --agent {agent}"
            )
    except ConfigConflict:
        state = "custom"
        hint = "Review the existing BotSting entry. It differs from the default and was left intact."
    except (OSError, ValueError, RecursionError):
        # Parser diagnostics can contain arbitrary project data.
        state = "invalid"
        fmt = "TOML (mcp_servers table)" if agent == "codex" else "JSON (mcpServers object)"
        hint = f"Check file permissions, linked paths and valid {fmt}."
    return dict(agent=agent, file=path.relative_to(project).as_posix(), state=state, next=hint)


def _previous(path: Path) -> dict[str, str]:
    # Bound input and accept only known labels, never text supplied in a previous report.
    with path.open("rb") as source:
        raw = source.read(65537)
    if len(raw) > 65536:
        raise ValueError
    data = json.loads(raw)
    if data["schema"] != SCHEMA or not isinstance(data["editors"], list):
        raise ValueError
    states = {}
    for row in data["editors"]:
        agent, state = row["agent"], row["state"]
        if agent not in AGENTS or state not in STATES or agent in states:
            raise ValueError
        states[agent] = state
    return states


def _render(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2)
    rows = report["editors"]
    title = f"{sum(r['state'] == 'configured' for r in rows)} of {len(rows)} entries match" if rows else "No editor detected"
    notes = ["Offline preview. No writes, server launches, model calls or charges.", SCOPE]
    if not report["on_path"]:
        notes.append(PATH_ERROR)
    if not rows:
        notes.append("Choose a project format to preview: " + " or ".join(f"botsting setup --agent {a}" for a in AGENTS))
    changes = report["changes"]
    if changes is not None:
        notes.append("Status changes: " + (", ".join(changes) or "none"))
    label = f"BotSting {__version__}  /  Python {sys.version.split()[0]}  /  MCP project setup"
    if fmt == "text":
        lines = [label, title, *notes]
        for r in rows:
            lines.extend(["", f"{r['agent']}  |  {r['file']}  |  {r['state'].title()}.", r["next"]])
        return "\n".join(lines)

    cards = "".join(
        f'<details open><summary><strong>{escape(r["agent"])}</strong> <span class="{r["state"]}">{r["state"]}</span></summary>'
        f"<code>{escape(r['file'])}</code><pre>{escape(r['next'])}</pre></details>"
        for r in rows
    )
    return (
        """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BotSting | MCP setup</title>
<style>
*{box-sizing:border-box}body{margin:auto;max-width:920px;padding:6vw 5%;background:#101319;color:#edf1f6;font:16px/1.55 system-ui}
header,span{color:#ffd077;font:600 13px monospace;letter-spacing:.05em}h1{font-size:clamp(28px,5vw,48px);margin:.4em 0}
p,code{color:#b9c3d4;overflow-wrap:anywhere}p{margin:.35em 0}section{margin-top:2em}
details{padding:20px;margin:12px 0;background:#191e28;border:1px solid #323b4c;border-radius:14px}
summary{cursor:pointer;font-size:20px}span{float:right;text-transform:uppercase;padding-top:8px}
.configured{color:#79dbb1}.invalid,.custom{color:#ff998e}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin-bottom:0;line-height:1.7}
@media print{body,details,p,code,span,header{background:white!important;color:black!important}details{break-inside:avoid}}
</style><main>"""
        + f"<header>{escape(label)}</header><h1>{title}</h1>"
        + "".join(f"<p>{escape(n)}</p>" for n in notes)
        + f"<section>{cards}</section></main></html>"
    )


def _run(args: argparse.Namespace) -> int:
    project = Path.cwd()
    agents = AGENTS if args.all else [args.agent] if args.agent else detect_agents(project, Path.home())
    rows = [_check(a, project) for a in agents]
    states = {r["agent"]: r["state"] for r in rows}
    changes = None
    if args.baseline:
        try:
            before = _previous(args.baseline)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            print("Cannot read baseline. Use a JSON report from botsting setup --format json.", file=sys.stderr)
            return EXIT_FAILED
        changes = [
            f"{a}: {before.get(a, 'unchecked')} -> {states.get(a, 'unchecked')}" for a in AGENTS if before.get(a) != states.get(a)
        ]
    on_path = bool(shutil.which("botsting"))
    failed = not on_path or any(s in ("custom", "invalid") for s in states.values())
    incomplete = not rows or any(s != "configured" for s in states.values())
    code = EXIT_FAILED if failed else EXIT_CHECK_FAILED if args.strict and (incomplete or changes) else EXIT_OK
    print(
        _render(
            dict(schema=SCHEMA, version=__version__, on_path=on_path, scope=SCOPE, editors=rows, changes=changes, exit_code=code),
            args.format,
        )
    )
    return code
