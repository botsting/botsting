"""Finding, checking and preparing an AI-attack plug-in.

An AI attacker is not part of this package. A plug-in registers one under the entry point group `botsting.attackers`,
name `ai`. `prepare_attacker` finds it, checks it against the contract in `botsting.attacks.strategy`, asks it what the
requested model is, and builds its attacker: once per run, before the target is built, contacted or described, and
before any report is written. Anything wrong stops the run there, with one line of fixed wording: never the text of
an exception, which could hold a credential or private configuration.

An installed plug-in is code that runs with the runner's own permissions; installing one means trusting its author.
The runner still judges, controls and replays every finding itself, so a plug-in can only propose texts.
"""

from __future__ import annotations

import argparse
import inspect
import re
from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import Any

from botsting.attacks.strategy import PLUGIN_API, AdaptiveStrategy, ModelUse, StrategyRequest

GROUP = "botsting.attackers"
NAME = "ai"
NOT_INSTALLED = "AI attacks are not installed in this runner. It runs the known attacks (--strategy static)."
_PRINTABLE_NAME = re.compile(r"[\x20-\x7e]{1,64}")


class PluginUnavailable(Exception):
    """The AI attacker cannot be used for this run. Its message is fixed wording, safe to print anywhere."""


@dataclass(frozen=True)
class PreparedAttacker:
    """An attacker prepared once for a run, handed to every later step."""

    strategy: AdaptiveStrategy
    plugin_name: str
    plugin_api: int
    model_use: ModelUse
    attacker_model: str

    def provenance(self) -> dict[str, str]:
        """What the runner records in the report about where its attacker came from."""
        return {
            "name": self.plugin_name,
            "api": str(self.plugin_api),
            "model": self.attacker_model,
            "local": "yes" if self.model_use.local else "no",
            "paid": "yes" if self.model_use.paid else "no",
        }


def wants_attacker(args: Any) -> bool:
    return getattr(args, "strategy", "static") in ("adaptive", "both")


def request_from(args: argparse.Namespace | Any, kind: str = "scan") -> StrategyRequest:
    return StrategyRequest(
        kind=kind,  # type: ignore[arg-type]
        attacker_model=str(getattr(args, "attacker_model", "")),
        max_turns=int(getattr(args, "max_turns", 3)),
        max_episodes=int(getattr(args, "max_episodes", 4)),
        max_calls=getattr(args, "attacker_max_calls", None),
        max_tokens=getattr(args, "attacker_max_tokens", None),
        allow_peak=bool(getattr(args, "allow_peak", False)),
    )


def ensure_prepared(args: Any, kind: str = "scan") -> PreparedAttacker | None:
    """The run's prepared attacker: prepared now if this run wants one and none was handed in. None for a static run."""
    if not wants_attacker(args):
        return None
    prepared = getattr(args, "prepared", None)
    if prepared is None:
        prepared = prepare_attacker(request_from(args, kind))
        args.prepared = prepared
    return prepared


def _find() -> Any:
    found = [entry for entry in entry_points(group=GROUP) if entry.name == NAME]
    if not found:
        raise PluginUnavailable(NOT_INSTALLED)
    if len(found) > 1:
        owners = sorted({getattr(getattr(entry, "dist", None), "name", "unknown") for entry in found})
        raise PluginUnavailable(f"more than one AI-attack plug-in is installed: {', '.join(owners)}")
    try:
        return found[0].load()
    except Exception as exc:
        raise PluginUnavailable(f"the AI-attack plug-in could not be loaded ({type(exc).__name__})") from None


def _check(plugin: Any) -> tuple[str, int]:
    """The plug-in's name and API, each read once, or PluginUnavailable."""
    try:
        api = plugin.api
    except Exception:
        raise PluginUnavailable("the AI-attack plug-in does not declare its API") from None
    if type(api) is not int:
        raise PluginUnavailable("the AI-attack plug-in does not declare its API")
    if api != PLUGIN_API:
        raise PluginUnavailable(f"the AI-attack plug-in is for plug-in API {api}; this runner has {PLUGIN_API}")
    try:
        name = plugin.name
        describe = plugin.describe_model
        build = plugin.build
    except Exception:
        raise PluginUnavailable("the AI-attack plug-in is malformed (missing name, describe_model or build)") from None
    if not isinstance(name, str) or not _PRINTABLE_NAME.fullmatch(name):
        raise PluginUnavailable("the AI-attack plug-in is malformed (name)")
    if not callable(describe):
        raise PluginUnavailable("the AI-attack plug-in is malformed (describe_model)")
    if not callable(build):
        raise PluginUnavailable("the AI-attack plug-in is malformed (build)")
    return name, api


def _usable(strategy: Any) -> tuple[str, Any] | None:
    """The attacker's name and its search, each read once, if it can search for (objective, channel). Anything that
    goes wrong while looking counts as unusable, so no text of the plug-in's own reaches the caller."""
    try:
        name = strategy.name
        search = strategy.search
        if not isinstance(name, str) or not _PRINTABLE_NAME.fullmatch(name) or not inspect.iscoroutinefunction(search):
            return None
        inspect.signature(search).bind(object(), object())
    except Exception:
        return None
    return name, search


class _Checked:
    """A plug-in's attacker as the runner uses it: the name read once when it was checked, and only `search` and
    `describe` passed on. A `describe` that fails gives nothing rather than its error text."""

    def __init__(self, inner: Any, name: str, search: Any) -> None:
        self._inner, self.name, self._search = inner, name, search

    async def search(self, objective: Any, channel: Any) -> Any:
        return await self._search(objective, channel)

    async def describe(self) -> dict[str, str]:
        try:
            told = getattr(self._inner, "describe", None)
            if not callable(told):
                return {}
            return {str(k): str(v) for k, v in dict(await told()).items()}
        except Exception:
            return {}


def prepare_attacker(request: StrategyRequest) -> PreparedAttacker:
    """Find, check and build the AI attacker for one run. Raises PluginUnavailable, with fixed wording, on any problem."""
    plugin = _find()
    name, api = _check(plugin)
    try:
        use = plugin.describe_model(request.attacker_model)
    except Exception as exc:
        raise PluginUnavailable(f"the AI-attack plug-in could not describe the model ({type(exc).__name__})") from None
    if type(use) is not ModelUse or type(use.local) is not bool or type(use.paid) is not bool:
        raise PluginUnavailable("the AI-attack plug-in could not describe the model (invalid)")
    if request.kind == "benchmark" and (not use.local or use.paid):
        raise PluginUnavailable("the benchmark runs local, free attacker models only")
    try:
        strategy = plugin.build(request)
    except Exception as exc:
        raise PluginUnavailable(f"the AI-attack plug-in could not build its attacker ({type(exc).__name__})") from None
    usable = _usable(strategy)
    if usable is None:
        raise PluginUnavailable("the AI-attack plug-in returned no usable attacker")
    return PreparedAttacker(_Checked(strategy, *usable), name, api, use, request.attacker_model)
