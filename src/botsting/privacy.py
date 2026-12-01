"""Whether a report, in any of the forms a scan writes, came from a scan with an AI attacker.

Such a report stays where it was made: `botsting conclusion` does not send it, the MCP tools do not return it, and a
public report never compares itself with it. It is recognized by what the file holds, whatever it is called:

- a scan with an AI-attack plug-in: the `plugin` section (JSON), `botstingPlugin` (SARIF), or PLUGIN_MARKER, the first
  line of the readable and browser reports and the statement;
- a scan with the AI attacker that earlier versions had built in: the `attacker` section (from 0.0.4's predecessors on
  main), the attack ids it gave its attacks (`adaptive-<tactic>:<place>:e<n>`), or the limitation every scan with an
  adaptive strategy records ("Discovery included the adaptive strategy ..."). The same traces mark any other adaptive
  strategy's report, which is kept private too.
"""

from __future__ import annotations

import json
from typing import Any

PLUGIN_MARKER = "<!-- botsting:plugin -->"
STRATEGY_LINE = "Discovery included the adaptive strategy"
_OLD_LABELS = ("Adaptive attacker: ", "<dt>Adaptive attacker</dt>")


def _adaptive_id(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("adaptive")


def from_ai_attacker(data: Any) -> bool:
    """For a report as read from JSON (a scan report or SARIF)."""
    if not isinstance(data, dict):
        return False
    if data.get("plugin") or data.get("attacker"):
        return True
    limitations = data.get("limitations")
    if isinstance(limitations, (list, tuple)) and any(isinstance(x, str) and STRATEGY_LINE in x for x in limitations):
        return True
    for finding in data.get("findings") or ():
        if isinstance(finding, dict) and (_adaptive_id(finding.get("attack_id")) or _adaptive_id(finding.get("technique"))):
            return True
    for item in data.get("suspected") or ():
        if isinstance(item, dict) and _adaptive_id(item.get("attack_id")):
            return True
    runs = data.get("runs")  # SARIF
    if isinstance(runs, list):
        for run in runs:
            if not isinstance(run, dict):
                continue
            if isinstance(run.get("properties"), dict) and run["properties"].get("botstingPlugin"):
                return True
            for result in run.get("results") or ():
                prints = result.get("partialFingerprints") if isinstance(result, dict) else None
                key = prints.get("botsting/v1") if isinstance(prints, dict) else None
                if isinstance(key, str) and _adaptive_id(key.split(":", 1)[-1]):
                    return True
    return False


def text_from_ai_attacker(text: str) -> bool:
    """For any file a scan writes, read as text. A JSON report or SARIF is judged by its structure only, so a target
    reply that happens to quote one of the markers cannot make a public report look private. Readable and browser
    reports and statements are judged by the markers in their metadata: the plug-in marker on the first line, the
    adaptive-strategy limitation every such scan records (in every version), and older versions' attacker line."""
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        return from_ai_attacker(data)
    return PLUGIN_MARKER in text or STRATEGY_LINE in text or any(label in text for label in _OLD_LABELS)
