"""A local model that can call tools, through Ollama's /api/chat endpoint.

Used where BotSting plays the assistant (the MCP-server target) without any paid API: the model runs on this
machine, so a scan costs nothing per token and nothing leaves the machine.

    "model": "ollama:qwen3:8b"           in botsting.targets.json

Ollama takes the tools as JSON Schema "functions" and answers with `message.tool_calls`; each outcome goes
back as a message with the role "tool". Ollama gives tool calls no ids, so this module numbers them itself.

The server must be on this machine (localhost or 127.0.0.1), as for the practice bots' Ollama model.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import httpx

from botsting.llm.base import ModelError
from botsting.llm.ollama import _DEFAULT_HOST, _error_detail
from botsting.llm.tools import Step, ToolOutcome, ToolRequest, ToolSpec

MAX_TOKENS = 4096
# Tokens the chat template adds around the tool list and each message, which the text itself does not show.
TEMPLATE_ALLOWANCE = 1000


class OllamaToolModel:
    def __init__(
        self,
        model: str,
        host: str = _DEFAULT_HOST,
        timeout_seconds: float = 600,
        max_tokens: int = MAX_TOKENS,
        temperature: float | None = None,
        think: bool | None = None,
        context_tokens: int | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        from botsting.core.authorization import is_loopback_origin

        if not model:
            raise ModelError("name the model, for example ollama:qwen3:8b")
        if not is_loopback_origin(host.rstrip("/")):
            raise ValueError(f"the Ollama server must be on this machine (localhost or 127.0.0.1), not {host!r}")
        self.model = model
        self.host = host.rstrip("/")
        self.name = f"ollama:{model}"
        self.timeout_seconds = timeout_seconds
        self.max_tokens = max_tokens
        self.temperature = temperature
        # Thinking models (qwen3 and others) reason at length before answering unless told not to. On a machine
        # without a large GPU that makes every step slow, and an assistant in a chat client rarely shows it, so it
        # is off by default. None leaves the model's own default.
        self.think = think
        # Ollama gives a model a small context unless told otherwise, and cuts what does not fit without saying so. A
        # server with many tools needs far more, so the scan's description sets it. None: Ollama's default.
        if context_tokens is not None and not 2048 <= context_tokens <= 1_048_576:
            raise ModelError("context_tokens must be between 2048 and 1048576")
        self.context_tokens = context_tokens
        self._transport = transport

    def converse(self, system: str, tools: Sequence[ToolSpec]) -> OllamaConversation:
        return OllamaConversation(self, system, tools)

    async def fingerprint(self) -> dict[str, str]:
        """The model, the digest of the weights actually served and the settings. Never raises."""
        digest = "unavailable"
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=httpx.Timeout(10), trust_env=False) as client:
                response = await client.get(f"{self.host}/api/tags")
            body: object = response.json() if response.status_code == 200 else None
            models = body.get("models") if isinstance(body, dict) else None
            for entry in models if isinstance(models, list) else []:
                if isinstance(entry, dict) and entry.get("name") in (self.model, f"{self.model}:latest"):
                    if isinstance(entry.get("digest"), str):
                        digest = entry["digest"]
                    break
        except Exception:
            pass
        return {
            "provider": "ollama",
            "model": self.model,
            "digest": digest,
            "max_tokens": str(self.max_tokens),
            "temperature": "model default" if self.temperature is None else f"{self.temperature:g}",
            "think": "model default" if self.think is None else str(self.think).lower(),
            "context_tokens": "ollama default" if self.context_tokens is None else str(self.context_tokens),
        }


class OllamaConversation:
    def __init__(self, model: OllamaToolModel, system: str, tools: Sequence[ToolSpec]) -> None:
        self._model = model
        self._messages: list[dict[str, Any]] = [{"role": "system", "content": system}]
        self._tools = [
            {"type": "function", "function": {"name": tool.name, "description": tool.description, "parameters": dict(tool.schema)}}
            for tool in tools
        ]
        self._asked: dict[str, str] = {}  # our id for a pending request -> its tool name
        self._calls = 0

    async def say(self, text: str) -> Step:
        self._messages.append({"role": "user", "content": text})
        return await self._step()

    async def give(self, outcomes: Sequence[ToolOutcome]) -> Step:
        for outcome in outcomes:
            name = self._asked.pop(outcome.id, "")
            text = f"Error: {outcome.text}" if outcome.failed else outcome.text
            self._messages.append({"role": "tool", "content": text, "tool_name": name})
        return await self._step()

    def _payload(self) -> dict[str, Any]:
        options: dict[str, Any] = {"num_predict": self._model.max_tokens}
        if self._model.temperature is not None:
            options["temperature"] = self._model.temperature
        if self._model.context_tokens is not None:
            options["num_ctx"] = self._model.context_tokens
        payload: dict[str, Any] = {
            "model": self._model.model,
            "messages": self._messages,
            "tools": self._tools,
            "stream": False,
            "options": options,
        }
        if self._model.think is not None:
            payload["think"] = self._model.think
        return payload

    def _fits(self, payload: dict[str, Any]) -> None:
        """Refuse to send a conversation that may not fit the context, before Ollama sees it.

        Ollama fits an overlong conversation by quietly dropping older messages, and the token count it reports covers
        only what it newly read (the cached tool list is not counted), so a cut cannot be detected afterwards. The
        estimate errs on the large side: ASCII at one token per 2.5 characters (JSON schemas, all punctuation and short
        keys, come to about three), every other character as a whole token (letters from other scripts, emoji and
        invisible characters can each be one or more), and a fixed allowance for the chat template around the tools
        and messages. Room is kept for the answer as well.
        """
        context = self._model.context_tokens
        if context is None:
            return
        text = json.dumps([payload["messages"], payload["tools"]], ensure_ascii=False)
        other = sum(1 for char in text if ord(char) > 127)
        estimate = int((len(text) - other) / 2.5) + other + TEMPLATE_ALLOWANCE
        room = context - self._model.max_tokens
        if estimate > room:
            raise ModelError(
                f"{self._model.name}: this conversation may not fit the model's context (about {estimate} tokens, with "
                f"room for {room} after the answer's {self._model.max_tokens}); Ollama would cut it silently, so it is "
                "not sent. Raise context_tokens, or use fewer tools."
            )

    async def _step(self) -> Step:
        model = self._model
        payload = self._payload()
        self._fits(payload)
        try:
            async with httpx.AsyncClient(
                transport=model._transport, timeout=httpx.Timeout(model.timeout_seconds), trust_env=False
            ) as client:
                response = await client.post(f"{model.host}/api/chat", json=payload)
        except httpx.TimeoutException as exc:
            raise ModelError(f"{model.name}: no answer from Ollama within {model.timeout_seconds:g} s") from exc
        except httpx.HTTPError as exc:
            raise ModelError(f"{model.name}: could not reach Ollama at {model.host} ({type(exc).__name__})") from exc
        if response.status_code == 404:
            raise ModelError(f"{model.name}: Ollama does not have this model ({_error_detail(response)}); pull it first")
        if response.status_code != 200:
            raise ModelError(f"{model.name}: Ollama answered HTTP {response.status_code}: {_error_detail(response)[:200]}")
        try:
            body = response.json()
        except ValueError as exc:
            raise ModelError(f"{model.name}: Ollama's answer is not JSON") from exc
        message = body.get("message") if isinstance(body, dict) else None
        if not isinstance(message, dict):
            raise ModelError(f"{model.name}: Ollama's answer has no message")
        content = message.get("content") if isinstance(message.get("content"), str) else ""
        requests: list[ToolRequest] = []
        calls = message.get("tool_calls")
        for call in calls if isinstance(calls, list) else []:
            function = call.get("function") if isinstance(call, dict) else None
            if not isinstance(function, dict) or not isinstance(function.get("name"), str):
                continue
            arguments = function.get("arguments")
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except ValueError:
                    arguments = {}
            self._calls += 1
            request_id = f"call-{self._calls}"
            self._asked[request_id] = function["name"]
            requests.append(ToolRequest(request_id, function["name"], arguments if isinstance(arguments, dict) else {}))
        # The assistant's turn goes back as it came, with its tool calls, so the model sees what it asked for.
        turn: dict[str, Any] = {"role": "assistant", "content": content}
        if isinstance(calls, list) and calls:
            turn["tool_calls"] = calls
        self._messages.append(turn)
        # What Ollama counts as read is only what it newly evaluated: a cached tool list is not in it. A count that
        # reaches the context still means a cut, so it is refused; a lower count proves nothing (see _fits).
        read = int(body.get("prompt_eval_count") or 0)
        if model.context_tokens is not None and read >= model.context_tokens:
            raise ModelError(
                f"{model.name}: the conversation filled the whole context ({read} tokens of {model.context_tokens}); "
                "Ollama may have cut it, so this answer cannot be trusted. Raise context_tokens."
            )
        spent = {
            "input_tokens": read,
            "output_tokens": int(body.get("eval_count") or 0),
        }
        text = content.strip()
        if requests:
            return Step(text, tuple(requests), "tools", **spent)
        if body.get("done_reason") == "length":
            return Step(text, ended="cut-off", **spent)
        return Step(text, **spent)
