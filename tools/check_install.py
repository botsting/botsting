"""Run against an installed BotSting release from a checkout, with no server or model access."""

import json
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        def run(*args: str, data: str = "") -> str:
            return subprocess.run(
                ["botsting", *args], input=data, cwd=folder, capture_output=True, check=True,
                text=True, encoding="utf-8", timeout=30,
            ).stdout

        assert run("--version").strip() == f"botsting {VERSION}"
        for agent in ("claude", "codex", "cursor", "antigravity"):
            assert f"botsting connect --agent {agent}" in run("setup", "--agent", agent)
            assert "dry_run" in run("connect", "--agent", agent, "--dry-run")
        assert not list(Path(folder).iterdir()), "dry-run changed the project"
        assert json.loads(run("setup", "--all", "--format", "json"))["schema"] == "botsting.setup.v1"
        assert run("setup", "--all", "--format", "html").count("<details open>") == 4
        messages = [
            {"id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "clientInfo": {"name": "install-check", "version": "1"}, "capabilities": {},
            }},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list"},
            {"id": 3, "method": "tools/call", "params": {"name": "doctor", "arguments": {}}},
        ]
        wire = "".join(json.dumps({"jsonrpc": "2.0", **m}) + "\n" for m in messages)
        responses = [json.loads(line) for line in run("mcp", data=wire).splitlines()]
        assert [r["id"] for r in responses] == [1, 2, 3]
        hello, listing, guide = (r["result"] for r in responses)
        assert hello["serverInfo"]["version"] == VERSION
        names = {t["name"] for t in listing["tools"]}
        assert {"doctor", "check_mcp_server", "read_report", "list_attacks", "suggest_fix", "verify_fix"} <= names
        assert not guide["isError"] and "check_mcp_server" in guide["content"][0]["text"]
        print(f"BotSting {VERSION}: four dry runs, MCP handshake, {len(names)} tools and setup guide passed.")


if __name__ == "__main__":
    main()
