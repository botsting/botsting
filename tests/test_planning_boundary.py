"""The boundary of the planning client, as far as a test can hold it.

The rule: the package behind `--ai`, with what it depends on, holds no model client, no provider SDK, no local
inference, no downloaded or generated code, and talks to one host. It carries the service's actions out; it writes no
message of its own.

What is checked here, by reading the package's source: what it imports (and what those modules import in turn), where
it can connect, that it reads no environment variable and builds no code, and that it ships nothing but Python files.

What is NOT checked here, and cannot be: that no function in the package composes or rewrites a message. No search for
words can show that code holds no strategy. That is for a person reading the diff; these tests support that reading and
do not replace it. (The tests that the text handed to the application is byte for byte the action's text, and that
nothing is sent when the service fails, are in test_planning_executor.py.)
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

import botsting.planning
from botsting.planning import transport

PACKAGE = Path(botsting.planning.__file__).parent
SOURCE = PACKAGE.parent  # src/botsting
MODULES = sorted(PACKAGE.glob("*.py"))

# Everything the package may import. Third-party: httpx alone, which the scanner already depends on.
THIRD_PARTY = {"httpx"}
OWN = {
    "botsting",  # the version
    "botsting.exits",
    "botsting.attacks.strategy",  # the interfaces a strategy implements
    "botsting.core.models",  # Attack and Attempt, the runner's own records
    "botsting.private_files",
    "botsting.reporting",  # the helper that writes a private file
    "botsting.planning",
    "botsting.planning.protocol",
    "botsting.planning.transport",
    "botsting.planning.credential",
    "botsting.planning.journal",
    "botsting.planning.executor",
    "botsting.planning.wiring",
}
# Standard-library modules that open connections, start programs or load code: none is needed here. (asyncio is
# imported for its sleep and its timeout only; httpx makes the one connection.)
NOT_NEEDED = {
    "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "telnetlib", "xmlrpc", "socketserver", "selectors",
    "subprocess", "multiprocessing", "ctypes", "importlib", "runpy", "pickle", "marshal", "shelve", "code", "codeop",
    "zipimport", "pkgutil", "webbrowser", "tempfile",
}  # fmt: skip


def tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imports(module: ast.AST, top_level_only: bool = False) -> set[str]:
    """Every module name an `import` or `from ... import` names: anywhere in the file, or only at its top level
    (what loading the module loads)."""
    nodes = ast.iter_child_nodes(module) if top_level_only else ast.walk(module)
    found: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "the package uses absolute imports only"
            found.add(node.module or "")
            found |= {f"{node.module}.{alias.name}" for alias in node.names}
    return found


def source_file(name: str) -> Path | None:
    """The file of a module of this project, or None for a name that is not one (a class, a function, another package)."""
    if name != "botsting" and not name.startswith("botsting."):
        return None
    base = SOURCE.joinpath(*name.split(".")[1:])
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def test_the_package_is_these_seven_python_files_and_nothing_else():
    names = sorted(path.name for path in PACKAGE.iterdir() if path.name != "__pycache__")
    assert names == ["__init__.py", "credential.py", "executor.py", "journal.py", "protocol.py", "transport.py", "wiring.py"]


def test_it_imports_the_standard_library_httpx_and_seven_named_modules_of_the_scanner():
    for path in MODULES:
        for name in imports(tree(path)):
            root = name.split(".")[0]
            if root == "botsting":
                module = name if source_file(name) is not None else name.rsplit(".", 1)[0]
                assert module in OWN, f"{path.name} imports {name}"
            else:
                assert root in sys.stdlib_module_names or root in THIRD_PARTY, f"{path.name} imports {name}"
                assert root not in NOT_NEEDED, f"{path.name} imports {name}"


def test_it_imports_no_model_client_and_no_provider_sdk():
    named = {name for path in MODULES for name in imports(tree(path))}
    assert not [name for name in named if name == "botsting.llm" or name.startswith("botsting.llm.")]
    # The test above already allows nothing third-party but httpx. These are named so that the intent is on the page:
    # the SDKs and runtimes a model client is usually built on, and other HTTP clients.
    sdks = ("anthropic", "openai", "ollama", "google", "vertexai", "cohere", "mistralai", "groq", "litellm",
            "langchain", "langchain_core", "llama_cpp", "llama_index", "transformers", "torch", "tensorflow",
            "onnxruntime", "mlx", "vllm", "huggingface_hub", "boto3", "requests", "aiohttp", "websockets", "grpc", "pyrit")  # fmt: skip
    assert not [name for name in named if name.split(".")[0] in sdks]


def test_loading_the_package_loads_nothing_of_the_model_code_either():
    """Follow the imports that run when a module is loaded, from the package through every module of the scanner they
    reach. None of them is under botsting.llm."""
    reached: set[str] = set()
    queue = [f"botsting.planning.{path.stem}" for path in MODULES if path.stem != "__init__"] + ["botsting.planning"]
    while queue:
        name = queue.pop()
        path = source_file(name)
        if name in reached or path is None:
            continue
        reached.add(name)
        parents = [".".join(name.split(".")[:size]) for size in range(1, name.count(".") + 1)]  # a package loads first
        queue += parents + sorted(imports(tree(path), top_level_only=True))
    assert "botsting.attacks.strategy" in reached and "botsting.core.models" in reached  # the walk does follow imports
    assert not [name for name in reached if name == "botsting.llm" or name.startswith("botsting.llm.")], sorted(reached)
    assert not [name for name in reached if name.startswith("botsting.attacks.") and name != "botsting.attacks.strategy"], (
        "the attack library and the plug-in loader are not part of the client"
    )


def test_httpx_is_used_in_one_module():
    users = [path.name for path in MODULES if "httpx" in {name.split(".")[0] for name in imports(tree(path))}]
    assert users == ["transport.py"]


def test_the_only_address_in_the_package_is_the_fixed_origin():
    assert transport.ORIGIN == "https://plan.botsting.com" and transport.BASE_PATH == "/v1/plan"
    addresses: list[tuple[str, str]] = []
    for path in MODULES:
        for node in ast.walk(tree(path)):
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                addresses += [
                    (path.name, found) for found in re.findall(r"[a-z][a-z0-9+.-]*://[^\s\"'<>)]*", text, re.IGNORECASE)
                ]
    assert addresses == [("transport.py", "https://plan.botsting.com")]
    # And no host is written without its scheme: the service's name appears in that one constant only.
    hosts = [path.name for path in MODULES for line in path.read_text(encoding="utf-8").splitlines() if "botsting.com" in line]
    assert hosts == ["transport.py"]


def test_the_package_reads_no_environment_variable():
    for path in MODULES:
        for node in ast.walk(tree(path)):
            name = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""
            assert name not in ("environ", "environb", "getenv", "putenv"), f"{path.name} line {node.lineno}"  # type: ignore[attr-defined]


def test_the_http_client_follows_no_redirect_takes_nothing_from_the_environment_and_never_turns_tls_checks_off():
    clients = [
        node
        for node in ast.walk(tree(PACKAGE / "transport.py"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("AsyncClient", "Client")
    ]
    assert len(clients) == 1
    given = {keyword.arg: keyword.value for keyword in clients[0].keywords}
    assert isinstance(given["follow_redirects"], ast.Constant) and given["follow_redirects"].value is False
    assert isinstance(given["trust_env"], ast.Constant) and given["trust_env"].value is False
    for path in MODULES:
        for node in ast.walk(tree(path)):
            if isinstance(node, ast.keyword):
                assert node.arg not in ("verify", "cert", "proxy", "proxies", "mounts", "base_url"), f"{path.name}: {node.arg}"


def test_the_package_builds_and_loads_no_code():
    for path in MODULES:
        for node in ast.walk(tree(path)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):  # the built-ins (re.compile is not one)
                assert node.func.id not in ("eval", "exec", "compile", "__import__"), f"{path.name} line {node.lineno}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                loaders = ("import_module", "run_path", "run_module", "exec_module", "load_module", "source_to_code")
                assert node.func.attr not in loaders, f"{path.name} line {node.lineno}"


def test_the_only_strings_handed_to_the_runners_channel_come_from_an_action():
    """In executor.py, every argument that can become a message or planted text is `<something>.text` of an action:
    never a literal, an f-string, or anything joined or formatted. A reading aid, not a proof."""
    module = tree(PACKAGE / "executor.py")
    payloads = [
        node.args[0]
        for node in ast.walk(module)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "try_payload"
    ]
    assert len(payloads) == 1 and isinstance(payloads[0], ast.Attribute) and payloads[0].attr == "text"
    (next_turn,) = [node for node in ast.walk(module) if isinstance(node, ast.AsyncFunctionDef) and node.name == "next_turn"]
    returned = [node.value for node in ast.walk(next_turn) if isinstance(node, ast.Return)]
    for value in returned:
        nothing = isinstance(value, ast.Constant) and value.value is None
        assert nothing or (isinstance(value, ast.Attribute) and value.attr == "text"), ast.dump(value)
    assert any(isinstance(value, ast.Attribute) for value in returned)
    # Nothing in the module joins, formats or replaces text that is then called `.text`.
    for node in ast.walk(module):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute):
            if node.func.value.attr == "text":
                assert node.func.attr in ("encode",), f"line {node.lineno}: .text.{node.func.attr}()"


def test_the_change_adds_no_dependency_and_no_entry_point():
    project = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == ["httpx>=0.27"]
    assert project["scripts"] == {"botsting": "botsting.entry:main"}
    assert "entry-points" not in project
