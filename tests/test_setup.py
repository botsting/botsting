import socket
import sys

import pytest

from botsting.cli import main
from botsting.connect import AGENTS


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("shutil.which", lambda name: "/bin/botsting" if name == "botsting" else None)
    monkeypatch.setattr(socket.socket, "connect", lambda *args: pytest.fail("unexpected connection"))
    monkeypatch.setattr("subprocess.Popen", lambda *args, **kwargs: pytest.fail("unexpected launch"))


@pytest.mark.parametrize("agent", AGENTS)
def test_round_trip(tmp_path, agent, capsys):
    args = ["setup", "--agent", agent]
    assert main(args) == 0
    assert not list(tmp_path.iterdir())
    command = f"botsting connect --agent {agent} --scope project"
    assert command in capsys.readouterr().out
    assert main(command.split()[1:]) == 0
    capsys.readouterr()
    assert main(args) == 0
    assert "Configured." in capsys.readouterr().out


@pytest.mark.parametrize(
    "content,expected",
    [
        ('{"mcpServers":{"botsting":{"command":"PRIVATE"}}}', "differs"),
        ('{"mcpServers":"PRIVATE"}', "JSON"),
        ("PRIVATE", "JSON"),
    ],
)
def test_bad_config_preserved(tmp_path, content, expected, capsys, monkeypatch):
    monkeypatch.setattr("botsting.setup.detect_agents", lambda *_: ["claude", "cursor"])
    path = tmp_path / ".mcp.json"
    path.write_text(content)
    assert main(["setup"]) == 2
    out = capsys.readouterr().out
    assert expected in out and "PRIVATE" not in out
    assert "connect --agent cursor" in out
    assert path.read_text() == content


def test_no_editor_and_missing_path(monkeypatch, capsys):
    monkeypatch.setattr("botsting.setup.detect_agents", lambda *_: [])
    assert main(["setup"]) == 0
    assert "setup --agent codex" in capsys.readouterr().out
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert main(["setup"]) == 2
    assert "PATH" in capsys.readouterr().out


def test_invalid_toml(tmp_path, capsys):
    folder = tmp_path / ".codex"
    folder.mkdir()
    (folder / "config.toml").write_text("PRIVATE = [")
    assert main(["setup", "--agent", "codex"]) == 2
    out = capsys.readouterr().out
    assert "TOML" in out and "PRIVATE" not in out


def test_missing_dependency(monkeypatch, capsys):
    from botsting.entry import main as entry

    monkeypatch.delitem(sys.modules, "botsting.cli")
    monkeypatch.delitem(sys.modules, "botsting.core.authorization")
    monkeypatch.delitem(sys.modules, "botsting.targets.base")
    monkeypatch.delitem(sys.modules, "botsting.attacks.library")
    monkeypatch.setitem(sys.modules, "httpx", None)
    assert entry() == 2
    assert "Missing httpx" in capsys.readouterr().err


def test_status_history(tmp_path, capsys):
    args = ["setup", "--agent", "cursor", "--strict", "--format", "json"]
    assert main(args) == 1
    baseline = tmp_path / "previous.json"
    baseline.write_text(capsys.readouterr().out)
    assert main(["connect", "--agent", "cursor"]) == 0
    capsys.readouterr()
    args += ["--baseline", str(baseline)]
    assert main(args) == 1
    report = capsys.readouterr().out
    assert "cursor: create -> configured" in report
    baseline.write_text(report)
    assert main(args) == 0
    assert main(["setup", "--agent", "codex", "--baseline", str(baseline)]) == 0
    assert "cursor: configured -> unchecked" in capsys.readouterr().out


@pytest.mark.parametrize("fmt", ["json", "html", "text"])
def test_report_excludes_project_values(tmp_path, capsys, fmt):
    (tmp_path / ".mcp.json").write_text('{"mcpServers":{"private":{"command":"<script>PRIVATE"}}}')
    assert main(["setup", "--all", "--format", fmt]) == 0
    out = capsys.readouterr().out
    assert all(a in out for a in AGENTS)
    assert "PRIVATE" not in out and "<script>" not in out and str(tmp_path) not in out
    if fmt == "html":
        assert out.count("<details open>") == 4


@pytest.mark.parametrize(
    "data", ["{}", "PRIVATE", '{"schema":"botsting.setup.v1","editors":[{"agent":"PRIVATE","state":"configured"}]}', " " * 65537]
)
def test_invalid_baseline(tmp_path, capsys, data):
    path = tmp_path / "bad.json"
    path.write_text(data)
    assert main(["setup", "--all", "--baseline", str(path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "Cannot read baseline" in captured.err and "PRIVATE" not in captured.err
