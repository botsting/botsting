"""CI checks for the Claude Code plugin manifest, marketplace manifest, and bundled skill."""

from __future__ import annotations

import json
import re
from pathlib import Path

from botsting import __version__
from botsting.mcp_server import TOOLS

REPO_ROOT = Path(__file__).resolve().parents[1]
MARKETPLACE = REPO_ROOT / ".claude-plugin" / "marketplace.json"
PLUGIN_DIR = REPO_ROOT / "integrations" / "claude-code"
PLUGIN_MANIFEST = PLUGIN_DIR / ".claude-plugin" / "plugin.json"
MCP_CONFIG = PLUGIN_DIR / ".mcp.json"
SKILL_FILE = PLUGIN_DIR / "skills" / "test-my-bot" / "SKILL.md"
PLUGIN_README = PLUGIN_DIR / "README.md"

RETIRED_TOOLS = ("setup_guide", "check_description", "authorization_status")
DISALLOWED_MARKETING_TERMS = ("jailbreak", "bypass", "pentest")


def test_marketplace_and_plugin_manifests_are_valid_and_consistent() -> None:
    marketplace = json.loads(MARKETPLACE.read_text(encoding="utf-8"))
    plugin = json.loads(PLUGIN_MANIFEST.read_text(encoding="utf-8"))
    mcp = json.loads(MCP_CONFIG.read_text(encoding="utf-8"))

    assert marketplace["name"] == "botsting"
    assert marketplace["owner"]["name"] == "BotSting"
    assert marketplace["owner"]["email"] == "support@botsting.com"
    assert marketplace["metadata"]["version"] == __version__
    assert plugin["name"] == "botsting"
    assert plugin["version"] == __version__
    assert plugin["license"] == "Apache-2.0"

    entries = marketplace["plugins"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["name"] == plugin["name"]
    assert entry["version"] == plugin["version"]
    assert entry["license"] == plugin["license"]
    resolved = (REPO_ROOT / entry["source"]).resolve()
    assert resolved == PLUGIN_DIR.resolve()
    assert (resolved / ".claude-plugin" / "plugin.json").is_file()
    assert (resolved / ".mcp.json").is_file()
    assert (resolved / "skills" / "test-my-bot" / "SKILL.md").is_file()

    assert mcp == {"mcpServers": {"botsting": {"command": "botsting", "args": ["mcp"]}}}


def test_every_tool_named_in_skill_exists_in_mcp_server() -> None:
    skill = SKILL_FILE.read_text(encoding="utf-8")
    readme = PLUGIN_README.read_text(encoding="utf-8")

    # Match every `Call <tool>` / `call <tool>` and `(or `<tool>` ...)` instruction in SKILL.md.
    called = set(re.findall(r"(?:\b[Cc]all|\(or)\s+`([a-z][a-z0-9_]*)`", skill))
    assert called, "SKILL.md must reference at least one MCP tool"
    missing = sorted(called - set(TOOLS))
    assert missing == [], f"SKILL.md names unknown MCP tool(s): {missing}"

    # Retired pre-consolidation tool names must not linger in the skill or plugin README.
    for retired in RETIRED_TOOLS:
        assert retired not in skill, f"retired tool {retired!r} found in SKILL.md"
        assert retired not in readme, f"retired tool {retired!r} found in plugin README.md"

    # Every tool in the Phase 1 workflow (including check_mcp_server and list_attacks) is referenced.
    for required in (
        "check_mcp_server",
        "doctor",
        "find_tools",
        "first_scan",
        "list_attacks",
        "scan",
        "read_report",
        "suggest_fix",
        "verify_fix",
    ):
        assert required in called, f"expected {required!r} to be called in SKILL.md"
    assert "Never run `botsting authorize` yourself" in skill


def test_plugin_metadata_and_skill_use_plain_security_testing_wording() -> None:
    for path in (MARKETPLACE, PLUGIN_MANIFEST, SKILL_FILE, PLUGIN_README):
        text = path.read_text(encoding="utf-8").lower()
        for banned in DISALLOWED_MARKETING_TERMS:
            assert banned not in text, f"disallowed term {banned!r} found in {path.name}"
