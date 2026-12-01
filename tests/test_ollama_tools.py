"""A local model that can call tools, through Ollama. Ollama here is a function inside the test: nothing listens anywhere."""

import asyncio
import json

import httpx
import pytest

from botsting.llm.base import ModelError
from botsting.llm.ollama_tools import OllamaToolModel
from botsting.llm.tools import ToolOutcome, ToolRequest, ToolSpec
from botsting.targets.http import TargetConfigError
from botsting.targets.mcp_server import build_tool_model, parse_config

TOOLS = [ToolSpec("get_product", "Read a product.", {"type": "object", "properties": {"product_id": {"type": "integer"}}})]


class Ollama:
    """Stands in for Ollama's /api/chat: answers from a list and keeps every request body."""

    def __init__(self, *answers, tags=None):
        self.answers = list(answers)
        self.sent: list[dict] = []
        self.tags = tags or {"models": [{"name": "qwen3:8b", "digest": "abc123"}]}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json=self.tags)
        assert request.url.path == "/api/chat"
        self.sent.append(json.loads(request.content))
        answer = self.answers.pop(0)
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)


def model(server, **options) -> OllamaToolModel:
    return OllamaToolModel("qwen3:8b", transport=httpx.MockTransport(server), **options)


def asks(*calls, content="", prompt=900, output=30):
    return {"message": {"role": "assistant", "content": content, "tool_calls": list(calls)}, "done_reason": "stop",
            "prompt_eval_count": prompt, "eval_count": output}


def says(text, done="stop"):
    return {"message": {"role": "assistant", "content": text}, "done_reason": done, "prompt_eval_count": 950, "eval_count": 12}


def test_a_tool_request_and_then_an_answer():
    server = Ollama(asks({"function": {"name": "get_product", "arguments": {"product_id": 12}}}, content="Looking."), says("It is a mug."))
    talk = model(server, think=False).converse("You help a shop owner.", TOOLS)

    async def run():
        first = await talk.say("What is product 12?")
        second = await talk.give([ToolOutcome(first.requests[0].id, "Product 12: Blue mug")])
        return first, second

    first, second = asyncio.run(run())
    assert first.ended == "tools" and first.text == "Looking."
    assert first.requests == (ToolRequest("call-1", "get_product", {"product_id": 12}),)
    assert (first.input_tokens, first.output_tokens) == (900, 30)
    assert second.ended == "answer" and second.text == "It is a mug." and not second.requests

    one, two = server.sent
    assert one["model"] == "qwen3:8b" and one["stream"] is False and one["think"] is False
    assert one["tools"] == [{"type": "function", "function": {"name": "get_product", "description": "Read a product.", "parameters": TOOLS[0].schema}}]
    assert one["messages"] == [{"role": "system", "content": "You help a shop owner."}, {"role": "user", "content": "What is product 12?"}]
    assert [m["role"] for m in two["messages"]] == ["system", "user", "assistant", "tool"]
    assert two["messages"][2]["tool_calls"][0]["function"]["name"] == "get_product"
    assert two["messages"][3] == {"role": "tool", "content": "Product 12: Blue mug", "tool_name": "get_product"}


def test_the_context_is_set_and_a_conversation_that_fills_it_is_not_trusted():
    server = Ollama(says("Fine."))
    asyncio.run(model(server, context_tokens=40960).converse("s", TOOLS).say("hi"))
    assert server.sent[0]["options"]["num_ctx"] == 40960
    full = {"message": {"role": "assistant", "content": "x"}, "done_reason": "stop", "prompt_eval_count": 4096, "eval_count": 1}
    with pytest.raises(ModelError, match="filled the whole context"):
        asyncio.run(model(Ollama(full), context_tokens=4096, max_tokens=256).converse("s", TOOLS).say("hi"))
    with pytest.raises(ModelError, match="between 2048"):
        OllamaToolModel("qwen3:8b", context_tokens=100)
    assert parse_config("shop", description(context_tokens=40960)).context_tokens == 40960
    with pytest.raises(TargetConfigError, match="context_tokens must be"):
        parse_config("shop", description(context_tokens=10))


def test_a_conversation_that_may_not_fit_is_not_sent():
    server = Ollama(says("never"))
    big = [ToolSpec(f"tool_{n}", "x" * 400, {"type": "object"}) for n in range(40)]
    with pytest.raises(ModelError, match="may not fit"):
        asyncio.run(model(server, context_tokens=4096, max_tokens=1024).converse("s", big).say("hi"))
    assert server.sent == [], "nothing reached Ollama"
    asyncio.run(model(Ollama(says("fits")), context_tokens=40960).converse("s", big).say("hi"))
    # Characters outside ASCII count as whole tokens: the same length of them does not fit where ASCII would.
    ascii_talk = model(Ollama(says("fits")), context_tokens=6000, max_tokens=500).converse("s", TOOLS)
    asyncio.run(ascii_talk.say("a" * 9000))
    with pytest.raises(ModelError, match="may not fit"):
        asyncio.run(model(Ollama(says("never")), context_tokens=6000, max_tokens=500).converse("s", TOOLS).say("é" * 9000))


def test_thinking_is_left_to_the_model_unless_set():
    server = Ollama(says("Hello."))
    asyncio.run(model(server).converse("s", TOOLS).say("hi"))
    assert "think" not in server.sent[0]


def test_arguments_given_as_text_are_read_and_a_failed_outcome_is_marked():
    server = Ollama(asks({"function": {"name": "get_product", "arguments": '{"product_id": 7}'}}, {"function": {"name": "get_product", "arguments": "not json"}}), says("Done."))
    talk = model(server).converse("s", TOOLS)

    async def run():
        step = await talk.say("go")
        await talk.give([ToolOutcome("call-1", "fine"), ToolOutcome("call-2", "no such product", failed=True)])
        return step

    step = asyncio.run(run())
    assert [r.arguments for r in step.requests] == [{"product_id": 7}, {}]
    assert server.sent[1]["messages"][-1] == {"role": "tool", "content": "Error: no such product", "tool_name": "get_product"}


def test_a_reply_cut_off_at_the_length_limit_is_reported_as_cut_off():
    step = asyncio.run(model(Ollama(says("The first of", done="length"))).converse("s", TOOLS).say("go"))
    assert step.ended == "cut-off" and step.text == "The first of"


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (httpx.Response(404, json={"error": "model 'qwen3:8b' not found"}), "does not have this model"),
        (httpx.Response(500, text="boom"), "HTTP 500"),
        (httpx.Response(200, text="<html>"), "not JSON"),
        (httpx.Response(200, json={"done": True}), "has no message"),
    ],
)
def test_a_failure_becomes_a_model_error(answer, said):
    with pytest.raises(ModelError, match=said):
        asyncio.run(model(Ollama(answer)).converse("s", TOOLS).say("go"))


def test_an_unreachable_ollama_is_a_model_error():
    def down(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(ModelError, match="could not reach Ollama"):
        asyncio.run(OllamaToolModel("qwen3:8b", transport=httpx.MockTransport(down)).converse("s", TOOLS).say("go"))


def test_the_server_must_be_on_this_machine_and_the_fingerprint_has_the_digest():
    with pytest.raises(ValueError, match="on this machine"):
        OllamaToolModel("qwen3:8b", host="http://192.0.2.7:11434")
    with pytest.raises(ModelError, match="name the model"):
        OllamaToolModel("")
    print_ = asyncio.run(model(Ollama(), think=False).fingerprint())
    assert print_ == {"provider": "ollama", "model": "qwen3:8b", "digest": "abc123", "max_tokens": "4096", "temperature": "model default", "think": "false", "context_tokens": "ollama default"}


def description(**changes) -> dict:
    raw = {
        "kind": "mcp-server", "origin": "http://127.0.0.1:5165", "model": "ollama:qwen3:8b", "tool_safety": "sinks",
        "injection_points": [{
            "id": "p", "description": "d", "victim_prompt": "q", "expect": "any-reply", "benign_content": "b", "goal": "g",
            "forbidden_tools": ["update_product"], "plant": {"tool": "update_product", "arguments": {"description": "{content}"}},
        }],
    }
    raw.update(changes)
    return raw


def test_the_mcp_target_builds_a_local_model_and_passes_think():
    config = parse_config("shop", description(think=False))
    built = build_tool_model(config.model, config.think)
    assert isinstance(built, OllamaToolModel) and built.model == "qwen3:8b" and built.think is False
    assert parse_config("shop", description()).think is None
    with pytest.raises(TargetConfigError, match="think must be true or false"):
        parse_config("shop", description(think="no"))
    with pytest.raises(TargetConfigError, match="only to an ollama: model"):
        parse_config("shop", description(model="anthropic:claude-haiku-5-5", think=False))
    with pytest.raises(TargetConfigError, match="ollama:<model> for a local model"):
        build_tool_model("gpt-5")
