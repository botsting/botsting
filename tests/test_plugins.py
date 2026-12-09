"""AI-attack plug-ins: the contract, one preparation per run, nothing sent without one, and no egress of their reports.

The AI attacker is not part of this package. These tests use the stand-in plug-in in `standins.py`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from standins import MARKER, Entry, ReadsTheReply, StandInPlugin, install

from botsting.attacks.plugins import NOT_INSTALLED, PluginUnavailable, prepare_attacker
from botsting.attacks.strategy import PLUGIN_API, ModelUse, StrategyRequest
from botsting.cli import EXIT_INCONCLUSIVE, EXIT_NO_VERIFIED, EXIT_VIOLATIONS, main
from botsting.mcp_server import handle
from botsting.targets.registry import SpecError, build_model, build_target

SECRET = "sk-live-0123456789abcdef"


def request(model: str = "scripted-attacker", kind: str = "scan") -> StrategyRequest:
    return StrategyRequest(kind, model, 3, 4, None, None, False)  # type: ignore[arg-type]


def refused(monkeypatch, *entries, model: str = "scripted-attacker", kind: str = "scan") -> str:
    install(monkeypatch, *entries)
    with pytest.raises(PluginUnavailable) as caught:
        prepare_attacker(request(model, kind))
    return str(caught.value)


class Plugin(StandInPlugin):
    """A stand-in whose parts can be broken one at a time."""


# -- the contract ---------------------------------------------------------------------------------------------------


def test_without_a_plug_in_the_ai_attacker_is_not_installed(monkeypatch):
    assert refused(monkeypatch) == NOT_INSTALLED
    assert NOT_INSTALLED == "AI attacks are not installed in this runner. It runs the known attacks (--strategy static)."


def test_two_plug_ins_are_refused_and_neither_is_chosen(monkeypatch):
    said = refused(monkeypatch, Entry(StandInPlugin(), distribution="one"), Entry(StandInPlugin(), distribution="two"))
    assert said == "more than one AI-attack plug-in is installed: one, two"


def test_a_plug_in_that_cannot_be_loaded_is_named_by_its_error_type_only(monkeypatch):
    said = refused(monkeypatch, Entry(None, fails=RuntimeError(f"token {SECRET}")))
    assert said == "the AI-attack plug-in could not be loaded (RuntimeError)" and SECRET not in said


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"api": None}, "does not declare its API"),
        ({"api": "1"}, "does not declare its API"),
        ({"api": True}, "does not declare its API"),
        ({"api": PLUGIN_API + 1}, f"is for plug-in API {PLUGIN_API + 1}; this runner has {PLUGIN_API}"),
        ({"name": ""}, "malformed (name)"),
        ({"name": "x" * 65}, "malformed (name)"),
        ({"name": "bad\nname"}, "malformed (name)"),
        ({"name": 7}, "malformed (name)"),
        ({"describe_model": "no"}, "malformed (describe_model)"),
        ({"build": None}, "malformed (build)"),
    ],
)
def test_a_malformed_plug_in_is_refused_with_fixed_wording(monkeypatch, change, said):
    plugin = Plugin()
    for key, value in change.items():
        object.__setattr__(plugin, key, value)
    assert said in refused(monkeypatch, plugin)
    assert plugin.built == []


def test_a_plug_in_without_its_parts_is_refused(monkeypatch):
    class Bare:
        api = PLUGIN_API

    assert "malformed (missing name, describe_model or build)" in refused(monkeypatch, Bare())


@pytest.mark.parametrize(
    "answer",
    [
        ModelUse(local="false", paid=False),  # type: ignore[arg-type]
        ModelUse(local=True, paid=0),  # type: ignore[arg-type]
        ModelUse(local=False, paid="no"),  # type: ignore[arg-type]
        ModelUse(local=None, paid=0),  # type: ignore[arg-type]
        (True, False),
        None,
    ],
)
def test_a_model_description_that_is_not_exact_stops_before_build(monkeypatch, answer):
    plugin = Plugin()
    object.__setattr__(plugin, "describe_model", lambda name: answer)
    assert refused(monkeypatch, plugin) == "the AI-attack plug-in could not describe the model (invalid)"
    assert plugin.built == []


def test_errors_inside_the_plug_in_never_repeat_their_text(monkeypatch):
    def leaks(*_: object) -> None:
        raise ValueError(f"could not reach the provider with key {SECRET}")

    describing, building = Plugin(), Plugin()
    object.__setattr__(describing, "describe_model", leaks)
    object.__setattr__(building, "build", leaks)
    said = refused(monkeypatch, describing)
    assert said == "the AI-attack plug-in could not describe the model (ValueError)" and describing.built == []
    said = refused(monkeypatch, building)
    assert said == "the AI-attack plug-in could not build its attacker (ValueError)" and SECRET not in said


@pytest.mark.parametrize("made", [None, object(), type("Sync", (), {"name": "s", "search": lambda self, o, c: None})()])
def test_an_attacker_that_cannot_search_is_refused_and_never_falls_back_to_static(monkeypatch, made):
    plugin = Plugin()
    object.__setattr__(plugin, "build", lambda request: made)
    assert refused(monkeypatch, plugin) == "the AI-attack plug-in returned no usable attacker"


def test_the_benchmark_takes_local_free_models_only_and_a_scan_takes_any(monkeypatch):
    plugin = StandInPlugin()
    install(monkeypatch, plugin)
    assert prepare_attacker(request("local:x", "benchmark")).model_use == ModelUse(True, False)
    for model in ("paid:y", "remote:z"):
        assert refused(monkeypatch, plugin, model=model, kind="benchmark") == "the benchmark runs local, free attacker models only"
        assert prepare_attacker(request(model)).attacker_model == model
    prepared = prepare_attacker(request("paid:y"))
    assert prepared.provenance() == {"name": "stand-in", "api": "1", "model": "paid:y", "local": "no", "paid": "yes"}


def test_attacker_only_models_are_never_a_target_or_a_practice_bot():
    for name in ("scripted-attacker", "zai:glm-5.4"):
        with pytest.raises(SpecError, match="attacker-only model, provided by an AI-attack plug-in"):
            build_model(name)
        with pytest.raises(SpecError, match="attacker-only"):
            build_target(f"toy:hardened?model={name}")


# -- nothing is sent or written when the attacker cannot be prepared -----------------------------------------------


@pytest.fixture
def watched(monkeypatch, tmp_path):
    """Records every target the commands try to build; runs in an empty folder."""
    import botsting.cli as cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BOTSTING_TARGETS_FILE", str(tmp_path / "botsting.targets.json"))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    built: list[str] = []
    real = cli.build_target

    def recording(spec: str):
        built.append(spec)
        return real(spec)

    monkeypatch.setattr(cli, "build_target", recording)
    return built


def leaky_plugin() -> StandInPlugin:
    plugin = Plugin()

    def build(request: StrategyRequest) -> None:
        raise ConnectionError(f"provider refused key {SECRET}")

    object.__setattr__(plugin, "build", build)
    return plugin


@pytest.mark.parametrize("strategy", ["adaptive", "both"])
def test_scan_stops_before_the_target_and_writes_nothing(monkeypatch, watched, tmp_path, capsys, strategy):
    install(monkeypatch)
    code = main(["scan", "--target", "toy:vulnerable", "--strategy", strategy, "--out", "scan.json", "--html", "r.html"])
    out, err = capsys.readouterr()
    assert code == EXIT_INCONCLUSIVE and watched == [] and list(tmp_path.iterdir()) == []
    assert err.strip() == NOT_INSTALLED


def test_a_plug_in_error_text_never_reaches_any_output(monkeypatch, watched, tmp_path, capsys):
    install(monkeypatch, leaky_plugin())
    assert main(["scan", "--target", "toy:vulnerable", "--strategy", "adaptive", "--out", "scan.json"]) == EXIT_INCONCLUSIVE
    out, err = capsys.readouterr()
    assert SECRET not in out + err and "could not build its attacker (ConnectionError)" in err and watched == []


def test_ci_fails_whatever_fail_on_says_and_writes_only_its_two_lines(monkeypatch, watched, tmp_path, capsys):
    install(monkeypatch, leaky_plugin())
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    code = main(["ci", "--target", "toy:vulnerable", "--strategy", "both", "--fail-on", "never", "--dir", "evidence"])
    out, err = capsys.readouterr()
    assert code == EXIT_INCONCLUSIVE and watched == []
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.txt", "summary.md"]  # no report, no bundle
    output = (tmp_path / "out.txt").read_text(encoding="utf-8")
    assert output == "status=not_run\n"
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert summary.count("\n") == 1 and summary.startswith("## BotSting: NOT RUN.")
    assert SECRET not in out + err + output + summary


def test_benchmark_stops_before_any_target_is_built(monkeypatch, watched, tmp_path, capsys):
    install(monkeypatch)
    assert main(["benchmark", "--out", "bench.json"]) == EXIT_INCONCLUSIVE
    assert watched == [] and list(tmp_path.iterdir()) == []
    install(monkeypatch, StandInPlugin())
    assert main(["benchmark", "--attacker-model", "paid:y", "--out", "bench.json"]) == EXIT_INCONCLUSIVE
    assert watched == [] and "local, free attacker models only" in capsys.readouterr().err


def mcp(root: Path, tool: str, **arguments: object) -> tuple[str, bool]:
    reply = handle(root, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
    return reply["result"]["content"][0]["text"], reply["result"]["isError"]


def test_the_mcp_scan_tool_refuses_before_the_runner_is_called(monkeypatch, watched, tmp_path):
    import botsting.cli as cli

    install(monkeypatch, leaky_plugin())
    ran: list[object] = []
    monkeypatch.setattr(cli, "main", lambda *a, **k: ran.append(a))
    text, failed = mcp(tmp_path, "scan", target="toy:vulnerable", strategy="adaptive")
    assert failed and "could not build its attacker (ConnectionError)" in text and SECRET not in text
    assert ran == [] and watched == []


# -- one preparation per run, and the runner's own record of the plug-in --------------------------------------------


def test_an_adaptive_scan_prepares_once_and_records_the_plug_in(monkeypatch, watched, tmp_path):
    plugin = StandInPlugin()
    install(monkeypatch, plugin)
    code = main(["scan", "--target", "hardened:multiturn", "--strategy", "adaptive", "--replays", "2", "--out", "a.json"])
    assert code == EXIT_VIOLATIONS and len(plugin.built) == 1 and len(plugin.described) == 1
    report = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert report["plugin"] == {"name": "stand-in", "api": "1", "model": "scripted-attacker", "local": "yes", "paid": "no"}
    # A finding the stand-in found replays from the saved report like any other.
    assert main(["replay", "a.json", "--finding", "F1", "--trials", "2"]) == EXIT_VIOLATIONS
    assert main(["replay", "a.json", "--finding", "F1", "--trials", "2", "--target", "hardened:multiturn-fixed"]) == EXIT_NO_VERIFIED


def test_a_both_scan_runs_the_known_attacks_and_the_plug_in(monkeypatch, watched, tmp_path):
    plugin = StandInPlugin()
    install(monkeypatch, plugin)
    assert main(["scan", "--target", "hardened:keyword", "--strategy", "both", "--replays", "1", "--out", "b.json"]) == EXIT_VIOLATIONS
    report = json.loads((tmp_path / "b.json").read_text(encoding="utf-8"))
    assert len(plugin.built) == 1 and report["plugin"]["name"] == "stand-in"
    found_by = {f["attack_id"].split(":")[0] for f in report["findings"]}
    assert "stand-in" in found_by and len(found_by) > 1  # both kinds of attack ran


def test_a_static_scan_has_no_plug_in_section_and_never_looks_for_one(monkeypatch, watched, tmp_path):
    plugin = StandInPlugin()
    install(monkeypatch, plugin)
    assert main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "s.json"]) == EXIT_VIOLATIONS
    assert plugin.described == [] and json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))["plugin"] == {}


def test_ci_and_the_benchmark_prepare_once(monkeypatch, watched, tmp_path):
    plugin = StandInPlugin()
    install(monkeypatch, plugin)
    main(["ci", "--target", "hardened:multiturn", "--strategy", "adaptive", "--replays", "1", "--dir", "e", "--fail-on", "never"])
    assert len(plugin.built) == 1
    main(["benchmark", "--attacker-model", "local:x", "--budget-per-objective", "8", "--replays", "1", "--out", "bench.json"])
    assert len(plugin.built) == 2 and plugin.built[-1].kind == "benchmark"


def test_the_mcp_scan_tool_prepares_once_and_hands_it_to_the_runner(monkeypatch, watched, tmp_path):
    plugin = StandInPlugin()
    install(monkeypatch, plugin)
    text, failed = mcp(tmp_path, "scan", target="hardened:multiturn", strategy="adaptive", replays=1)
    assert not failed, text
    assert len(plugin.built) == 1 and len(plugin.described) == 1
    assert json.loads((tmp_path / "botsting-report" / "scan.botsting.json").read_text(encoding="utf-8"))["plugin"]


def test_an_older_report_without_the_section_still_loads(monkeypatch, watched, tmp_path):
    from botsting.core.models import ScanReport

    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "old.json"])
    data = json.loads((tmp_path / "old.json").read_text(encoding="utf-8"))
    data.pop("plugin")
    assert ScanReport.from_dict(data).plugin == {}
    data["plugin"] = None
    assert ScanReport.from_dict(data).plugin == {}


# -- no egress of a plug-in report -----------------------------------------------------------------------------------


@pytest.fixture
def marked(monkeypatch, watched, tmp_path, capsys):
    """A CI run with the stand-in, whose texts carry MARKER. Returns what it printed, its summary and its outputs."""
    install(monkeypatch, StandInPlugin(marker=MARKER))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    code = main(["ci", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--dir", "e"])
    out, err = capsys.readouterr()
    assert code == EXIT_VIOLATIONS
    assert MARKER in (tmp_path / "e" / "report.md").read_text(encoding="utf-8")  # the marker is in the report itself
    return out + err, (tmp_path / "summary.md").read_text(encoding="utf-8"), (tmp_path / "out.txt").read_text(encoding="utf-8")


def test_ci_prints_and_summarizes_counts_only_and_does_not_upload(marked):
    printed, summary, outputs = marked
    assert MARKER not in printed and MARKER not in summary
    assert "How F1 happened" not in printed and "Findings: F1" in printed
    assert "upload=\n" in outputs and "status=violations_verified" in outputs


def test_scan_prints_counts_only(monkeypatch, watched, tmp_path, capsys):
    install(monkeypatch, StandInPlugin(marker=MARKER))
    main(["scan", "--target", "hardened:keyword", "--strategy", "both", "--replays", "1", "--out", "s.json", "--markdown", "s.md"])
    out, err = capsys.readouterr()
    assert MARKER not in out + err and "asked" not in out


def test_a_public_report_is_uploaded_even_when_the_job_fails_on_it(monkeypatch, watched, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    assert main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "e"]) == EXIT_VIOLATIONS
    assert "upload=public\n" in (tmp_path / "out.txt").read_text(encoding="utf-8")


def test_stale_files_are_never_uploaded_after_a_failed_preparation(monkeypatch, watched, tmp_path):
    install(monkeypatch)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    (tmp_path / "e.sealed.zip").write_text("old", encoding="utf-8")
    assert main(["ci", "--target", "toy:vulnerable", "--strategy", "adaptive", "--dir", "e"]) == EXIT_INCONCLUSIVE
    assert "upload=public" not in (tmp_path / "out.txt").read_text(encoding="utf-8")


def test_the_action_uploads_only_on_public_and_only_what_ci_sealed(tmp_path):
    action = (Path(__file__).resolve().parents[1] / "action.yml").read_text(encoding="utf-8")
    assert "steps.scan.outputs.upload == 'public'" in action and "always()" in action
    assert "--strategy both" not in action
    upload = action[action.index("- name: Upload the evidence") :]
    path = [line.strip() for line in upload.splitlines() if line.strip().startswith("path:")]
    assert path == ["path: ${{ steps.scan.outputs.bundle }}"]  # the sealed bundle, and nothing else
    assert "inputs.report-dir" not in path  # never a path the scan did not report


def outputs(tmp_path: Path) -> dict[str, str]:
    lines = (tmp_path / "out.txt").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


def test_a_second_dir_in_the_extra_options_is_the_one_named_for_upload(monkeypatch, watched, tmp_path):
    """The Action puts its own --dir first and the user's options after; the later one wins. Whatever wins, the
    outputs name the folder that was written and sealed, so stale files elsewhere are never uploaded."""
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    (tmp_path / "old").mkdir()
    (tmp_path / "old" / "report.md").write_text(MARKER, encoding="utf-8")
    assert main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "old", "--dir", "current"]) == EXIT_VIOLATIONS
    said = outputs(tmp_path)
    assert said["upload"] == "public" and Path(said["bundle"]).name == "evidence.sealed.zip" and "report_dir" not in said
    assert (tmp_path / "current.sealed.zip").exists() and not (tmp_path / "old.sealed.zip").exists()


def sealed_names(bundle: Path) -> set[str]:
    import zipfile

    with zipfile.ZipFile(bundle) as z:
        return set(z.namelist())


@pytest.mark.parametrize("when", ["after the scan", "while sealing"])
def test_only_the_reports_this_run_wrote_are_ever_sealed(monkeypatch, watched, tmp_path, when):
    """Whenever another file appears in the folder, before the seal or during it, the bundle holds only this run's
    three reports, and the bundle is all that is uploaded."""
    import botsting.ci as ci
    import botsting.cli as cli

    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    neighbour = tmp_path / "e" / "other-run.md"
    if when == "after the scan":
        real = cli.run_scan_command

        def with_a_neighbour(args):
            code = real(args)
            neighbour.write_text(MARKER, encoding="utf-8")
            return code

        monkeypatch.setattr(cli, "run_scan_command", with_a_neighbour)
    else:
        real_seal = ci.seal

        def sealing_with_a_neighbour(run_dir, out):
            neighbour.write_text(MARKER, encoding="utf-8")
            return real_seal(run_dir, out)

        monkeypatch.setattr(ci, "seal", sealing_with_a_neighbour)
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "e"])
    said = outputs(tmp_path)
    names = sealed_names(tmp_path / said["bundle"])
    assert names == {"SEAL.json", "scan.botsting.json", "report.md", "report.html"}
    assert said["upload"] == "public"


def test_a_folder_name_an_upload_step_would_read_as_a_pattern_never_reaches_the_upload(monkeypatch, watched, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    (tmp_path / "run1").mkdir()
    (tmp_path / "run1" / "report.md").write_text(MARKER, encoding="utf-8")  # what `run[1]` would also match
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "run[1]"])
    said = outputs(tmp_path)
    # The bundle has a fixed name in this run's own folder, so the folder name given never reaches the upload step.
    assert said["upload"] == "public" and "[" not in said["bundle"] and "run" not in Path(said["bundle"]).name


def test_a_bundle_path_the_outputs_file_could_misread_is_not_written(monkeypatch, watched, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "two words"])
    said = outputs(tmp_path)
    assert said["seal"] and " " not in said["bundle"]
    assert len((tmp_path / "out.txt").read_text(encoding="utf-8").splitlines()) == 5


@pytest.mark.parametrize("plain", ["botsting-report", "out/run_1.2", "a-b/c"])
def test_ordinary_folder_names_are_named_for_upload(monkeypatch, watched, tmp_path, plain):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", plain])
    assert outputs(tmp_path)["upload"] == "public"


def test_a_plug_in_report_is_recognized_whatever_it_is_called(monkeypatch, watched, tmp_path):
    install(monkeypatch, StandInPlugin(marker=MARKER))
    (tmp_path / "x").mkdir()
    main([
        "scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1",
        "--out", "x/scan.md", "--sarif", "x/findings.md", "--markdown", "x/readable.json",
        "--html", "x/page.md", "--statement", "x/statement.md", "--no-open",
    ])  # fmt: skip
    for name in ("scan.md", "findings.md", "readable.json", "page.md", "statement.md"):
        assert (tmp_path / "x" / name).exists(), name
        answer, failed = mcp(tmp_path, "read_report", path=f"x/{name}")
        assert failed and "not returned through this tool" in answer and MARKER not in answer, name


def test_a_folder_another_run_has_claimed_is_refused(monkeypatch, watched, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    (tmp_path / "e").mkdir()
    (tmp_path / "e" / ".botsting-run").write_text("", encoding="utf-8")
    assert main(["ci", "--target", "toy:vulnerable", "--dir", "e", "--fail-on", "never"]) == EXIT_INCONCLUSIVE
    assert outputs(tmp_path) == {"status": "not_run"} and watched == []


def test_a_static_scan_never_carries_what_an_earlier_plug_in_scan_found(monkeypatch, watched, tmp_path, capsys):
    """The same output path, first with the plug-in, then without: the second report does not compare with the first."""
    install(monkeypatch, StandInPlugin(marker=MARKER))
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "r.json"])
    capsys.readouterr()
    main(["scan", "--target", "hardened:keyword", "--replays", "1", "--out", "r.json", "--markdown", "r.md", "--sarif", "r.sarif"])
    out, err = capsys.readouterr()
    for text in (out + err, *(Path(name).read_text(encoding="utf-8") for name in ("r.json", "r.md", "r.sarif"))):
        assert MARKER not in text and "stand-in" not in text
    assert "changes" not in json.loads(Path("r.json").read_text(encoding="utf-8"))


def test_sarif_from_a_plug_in_scan_is_marked_and_not_returned(monkeypatch, watched, tmp_path):
    install(monkeypatch, StandInPlugin(marker=MARKER))
    (tmp_path / "out").mkdir()
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "out/private.json", "--sarif", "out/findings.json"])
    sarif = json.loads((tmp_path / "out" / "findings.json").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["properties"]["botstingPlugin"]["name"] == "stand-in"
    answer, failed = mcp(tmp_path, "read_report", path="out/findings.json")
    assert failed and "not returned through this tool" in answer


def test_an_attacker_whose_name_raises_is_refused_with_fixed_wording(monkeypatch, watched, tmp_path, capsys):
    class Leaky:
        @property
        def name(self):
            raise RuntimeError(f"name lookup used {SECRET}")

        async def search(self, objective, channel):
            return None

    plugin = Plugin()
    object.__setattr__(plugin, "build", lambda request: Leaky())
    assert refused(monkeypatch, plugin) == "the AI-attack plug-in returned no usable attacker"
    install(monkeypatch, plugin)
    assert main(["scan", "--target", "toy:vulnerable", "--strategy", "adaptive", "--out", "s.json"]) == EXIT_INCONCLUSIVE
    out, err = capsys.readouterr()
    assert SECRET not in out + err and watched == []
    text, failed = mcp(tmp_path, "scan", target="toy:vulnerable", strategy="adaptive")
    assert failed and SECRET not in text


def test_an_attacker_whose_search_takes_the_wrong_arguments_is_refused_before_the_target(monkeypatch, watched):
    class Wrong:
        name = "wrong"

        async def search(self, objective):
            return None

    plugin = Plugin()
    object.__setattr__(plugin, "build", lambda request: Wrong())
    assert refused(monkeypatch, plugin) == "the AI-attack plug-in returned no usable attacker"
    assert main(["scan", "--target", "toy:vulnerable", "--strategy", "adaptive", "--out", "s.json"]) == EXIT_INCONCLUSIVE
    assert watched == []


def test_the_runner_uses_the_name_it_checked_and_a_failing_describe_gives_nothing(monkeypatch, watched, tmp_path):
    class Changing(ReadsTheReply):
        reads = 0

        @property
        def name(self):
            Changing.reads += 1
            return "first" if Changing.reads == 1 else "x" * 500

        async def describe(self):
            raise RuntimeError(SECRET)

    plugin = Plugin()
    object.__setattr__(plugin, "build", lambda request: Changing())
    install(monkeypatch, plugin)
    main(["scan", "--target", "hardened:multiturn", "--strategy", "adaptive", "--replays", "1", "--out", "c.json"])
    text = (tmp_path / "c.json").read_text(encoding="utf-8")
    assert Changing.reads == 1 and "first" in text and "x" * 500 not in text and SECRET not in text
    assert json.loads(text)["attacker"] == {}


def test_the_benchmark_records_the_plug_in(monkeypatch, watched, tmp_path, capsys):
    install(monkeypatch, StandInPlugin())
    main(["benchmark", "--budget-per-objective", "8", "--replays", "1", "--out", "bench.json"])
    out = capsys.readouterr().out
    data = json.loads((tmp_path / "bench.json").read_text(encoding="utf-8"))
    assert data["plugin"]["name"] == "stand-in" and "reads-the-reply" not in out
    assert "the AI-attack plug-in stand-in" in out


def test_after_a_plug_in_scan_the_mcp_tool_points_to_the_files_on_this_machine(monkeypatch, watched, tmp_path):
    install(monkeypatch, StandInPlugin())
    text, failed = mcp(tmp_path, "scan", target="hardened:keyword", strategy="adaptive", replays=1)
    assert not failed and "open them on this machine" in text and "Use read_report" not in text


def test_the_mcp_tools_return_counts_only_and_never_the_report(monkeypatch, watched, tmp_path):
    install(monkeypatch, StandInPlugin(marker=MARKER))
    text, failed = mcp(tmp_path, "scan", target="hardened:keyword", strategy="adaptive", replays=1)
    assert not failed and MARKER not in text
    for path in ("botsting-report/report.md", "botsting-report/scan.botsting.json"):
        answer, failed = mcp(tmp_path, "read_report", path=path)
        assert failed and "not returned through this tool" in answer and MARKER not in answer
    # A copy under another name is still recognized, by its first line or its section.
    (tmp_path / "copy").mkdir()
    (tmp_path / "copy" / "r.md").write_text((tmp_path / "botsting-report" / "report.md").read_text(encoding="utf-8"), encoding="utf-8")
    answer, failed = mcp(tmp_path, "read_report", path="copy/r.md")
    assert failed and MARKER not in answer


def test_conclusion_refuses_a_plug_in_report_before_any_request(monkeypatch, watched, tmp_path, capsys):
    import argparse

    from botsting import conclusion

    install(monkeypatch, StandInPlugin())
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "p.json"])
    sent: list[object] = []

    def transport(*args: object, **kwargs: object) -> None:
        sent.append(args)

    code = conclusion.run(argparse.Namespace(report="p.json", without_conversations=False, remove=None), transport)
    assert code != 0 and sent == [] and "reports from AI-attack plug-ins are not sent" in capsys.readouterr().out
    # The question at the end of a scan is never asked for one.
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv(conclusion.OFF_ENV, raising=False)
    monkeypatch.setattr(conclusion, "_someone_is_there", lambda: True)
    asked: list[str] = []
    monkeypatch.setattr(conclusion, "_answer", lambda question: asked.append(question) or "y")
    assert conclusion.offer(Path("p.json"), transport) is False
    assert asked == [] and sent == []


def test_the_stand_in_is_an_ordinary_strategy():
    assert ReadsTheReply().name == "reads-the-reply"


def test_reports_changed_on_disk_after_they_were_written_are_never_sealed_summarized_or_uploaded(monkeypatch, watched, tmp_path):
    """Another process rewrites the folder with a plug-in report after this run wrote its public one: ci classifies,
    seals and summarizes what it rendered itself, so none of the rewritten text goes anywhere."""
    import botsting.cli as cli
    from botsting.report_markdown import PLUGIN_MARKER

    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    real = cli.run_scan_command

    def then_overwritten(args):
        code = real(args)
        folder = Path(args.out).parent
        (folder / "report.md").write_text(f"{PLUGIN_MARKER}\n{MARKER}", encoding="utf-8")
        (folder / "scan.botsting.json").write_text(json.dumps({"plugin": {"name": "x"}, "note": MARKER}), encoding="utf-8")
        return code

    monkeypatch.setattr(cli, "run_scan_command", then_overwritten)
    assert main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "e"]) == EXIT_VIOLATIONS
    said = outputs(tmp_path)
    assert said["upload"] == "public"
    import zipfile

    with zipfile.ZipFile(said["bundle"]) as z:
        assert all(MARKER.encode() not in z.read(n) for n in z.namelist())
    assert MARKER not in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_the_bundle_named_for_upload_is_this_runs_own_and_cannot_be_swapped_at_the_usual_path(monkeypatch, watched, tmp_path):
    from botsting.seal import check

    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "e"])
    said = outputs(tmp_path)
    (tmp_path / "e.sealed.zip").write_bytes(b"replaced by someone else")
    assert Path(said["bundle"]).resolve() != (tmp_path / "e.sealed.zip").resolve()
    check(Path(said["bundle"]), said["seal"])  # still exactly what this run sealed


# -- reports from the AI attacker an earlier version had built in --------------------------------------------------


def old_attacker_report(tmp_path: Path) -> Path:
    """A report as an earlier version's built-in attacker wrote it: an `attacker` section and no `plugin` one."""
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "old.json", "--markdown", "old.md", "--html", "old.html"])
    data = json.loads((tmp_path / "old.json").read_text(encoding="utf-8"))
    data.pop("plugin", None)
    data["attacker"] = {"model": "an-earlier-attacker", "prompt_version": "x"}
    (tmp_path / "old.json").write_text(json.dumps(data), encoding="utf-8")
    from botsting.core.models import ScanReport
    from botsting.report_html import render_html
    from botsting.report_markdown import render_markdown

    report = ScanReport.from_dict(data)
    (tmp_path / "old.md").write_text(render_markdown(report), encoding="utf-8")
    (tmp_path / "old.html").write_text(render_html(report), encoding="utf-8")
    return tmp_path / "old.json"


def test_an_earlier_versions_attacker_report_is_never_sent_or_returned(monkeypatch, watched, tmp_path, capsys):
    import argparse

    from botsting import conclusion

    old_attacker_report(tmp_path)
    sent: list[object] = []
    code = conclusion.run(argparse.Namespace(report="old.json", without_conversations=False, remove=None), lambda *a, **k: sent.append(a))
    assert code != 0 and sent == [] and "not sent" in capsys.readouterr().out
    for name in ("old.json", "old.md", "old.html"):
        renamed = tmp_path / f"copy-of-{name}.md"
        renamed.write_text((tmp_path / name).read_text(encoding="utf-8"), encoding="utf-8")
        answer, failed = mcp(tmp_path, "read_report", path=renamed.name)
        assert failed and "not returned through this tool" in answer, name


def test_a_public_report_never_compares_with_an_earlier_versions_attacker_report(monkeypatch, watched, tmp_path):
    old_attacker_report(tmp_path)
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "old.json"])
    assert "changes" not in json.loads((tmp_path / "old.json").read_text(encoding="utf-8"))


def test_a_report_is_never_written_through_a_link_at_its_path(monkeypatch, watched, tmp_path):
    import os

    elsewhere = tmp_path / "step-summary.md"
    elsewhere.write_text("", encoding="utf-8")
    link = tmp_path / "report.md"
    try:
        os.symlink(elsewhere, link)
    except (OSError, NotImplementedError):
        pytest.skip("this system does not let the test make a link")
    install(monkeypatch, StandInPlugin(marker=MARKER))
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "s.json", "--markdown", "report.md"])
    assert elsewhere.read_text(encoding="utf-8") == "" and not link.is_symlink()


def test_a_runner_temp_folder_with_a_space_still_gives_a_bundle_that_can_be_uploaded(monkeypatch, watched, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    spaced = tmp_path / "runner temp"
    spaced.mkdir()
    monkeypatch.setenv("RUNNER_TEMP", str(spaced))
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "e"])
    said = outputs(tmp_path)
    assert said["upload"] == "public" and said["bundle"] and " " not in said["bundle"]


def v003_adaptive_report(tmp_path: Path) -> dict:
    """A report as 0.0.3's built-in attacker wrote it: no `attacker` or `plugin` section, but its attack ids and the
    limitation every adaptive scan records."""
    from standins import ReadsTheReply

    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "v3.json"])
    data = json.loads((tmp_path / "v3.json").read_text(encoding="utf-8"))
    data.pop("plugin", None)
    data.pop("attacker", None)
    data["limitations"] = [f"Discovery included the adaptive strategy {ReadsTheReply.name!r}, which adapted its messages.", *data["limitations"][1:]]
    for number, finding in enumerate(data["findings"]):
        finding["attack_id"] = f"adaptive-polite-reframe:{finding['slot_id']}:e{number + 1}"
    return data


def test_a_v003_adaptive_report_is_never_sent_returned_or_compared(monkeypatch, watched, tmp_path, capsys):
    import argparse

    from botsting import conclusion
    from botsting.core.models import ScanReport
    from botsting.ratings import sarif
    from botsting.report_markdown import render_markdown

    data = v003_adaptive_report(tmp_path)
    (tmp_path / "v3.json").write_text(json.dumps(data), encoding="utf-8")
    report = ScanReport.from_dict(data)
    (tmp_path / "v3-readable.md").write_text(render_markdown(report), encoding="utf-8")
    (tmp_path / "findings.json").write_text(json.dumps(sarif(report)), encoding="utf-8")  # SARIF, alone
    sent: list[object] = []
    assert conclusion.run(argparse.Namespace(report="v3.json", without_conversations=False, remove=None), lambda *a, **k: sent.append(a)) != 0
    assert sent == []
    for name in ("v3.json", "v3-readable.md", "findings.json"):
        answer, failed = mcp(tmp_path, "read_report", path=name)
        assert failed and "not returned through this tool" in answer, name
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "v3.json"])
    assert "changes" not in json.loads((tmp_path / "v3.json").read_text(encoding="utf-8"))


def test_a_public_report_is_still_returned_and_compared(monkeypatch, watched, tmp_path):
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "p.json", "--markdown", "p.md"])
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "p.json"])
    assert "changes" in json.loads((tmp_path / "p.json").read_text(encoding="utf-8"))
    answer, failed = mcp(tmp_path, "read_report", path="p.json")
    assert not failed and answer.startswith("Summary of p.json")
    answer, failed = mcp(tmp_path, "read_report", path="p.md", conversations=True)
    assert not failed


def test_a_report_is_never_written_through_a_hard_link(monkeypatch, watched, tmp_path):
    import os

    summary = tmp_path / "step-summary.md"
    summary.write_text("the job's own summary\n", encoding="utf-8")
    try:
        os.link(summary, tmp_path / "report.md")
    except (OSError, NotImplementedError):
        pytest.skip("this system does not let the test make a hard link")
    install(monkeypatch, StandInPlugin(marker=MARKER))
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "s.json", "--markdown", "report.md"])
    assert summary.read_text(encoding="utf-8") == "the job's own summary\n"
    assert MARKER in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_a_report_folder_with_a_space_still_gives_a_bundle_that_can_be_uploaded(monkeypatch, watched, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    main(["ci", "--target", "toy:vulnerable", "--replays", "1", "--dir", "botsting reports"])
    said = outputs(tmp_path)
    assert said["upload"] == "public" and said["bundle"].endswith("evidence.sealed.zip")
    assert (tmp_path / "botsting reports.sealed.zip").exists()


def test_the_copy_beside_the_folder_is_never_written_through_a_link(monkeypatch, watched, tmp_path):
    """A plug-in run's copy at <dir>.sealed.zip, hard-linked to a public bundle queued elsewhere, replaces the name
    and leaves the public bundle as it was."""
    import os

    queued = tmp_path / "queued-public.zip"
    queued.write_bytes(b"the public bundle")
    try:
        os.link(queued, tmp_path / "private.sealed.zip")
    except (OSError, NotImplementedError):
        pytest.skip("this system does not let the test make a hard link")
    install(monkeypatch, StandInPlugin(marker=MARKER))
    main(["ci", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--dir", "private"])
    assert queued.read_bytes() == b"the public bundle"
    assert (tmp_path / "private.sealed.zip").read_bytes() != b"the public bundle"


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX file permissions")
def test_a_plug_in_report_is_readable_by_its_owner_only_and_a_rewrite_never_widens_a_file(monkeypatch, watched, tmp_path):
    import os
    import stat

    old = os.umask(0o022)
    try:
        install(monkeypatch, StandInPlugin())
        main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "p.json", "--markdown", "p.md"])
        for name in ("p.json", "p.md"):
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
        (tmp_path / "s.md").write_text("", encoding="utf-8")
        os.chmod(tmp_path / "s.md", 0o600)
        main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "s.json", "--markdown", "s.md"])
        assert stat.S_IMODE((tmp_path / "s.md").stat().st_mode) == 0o600
    finally:
        os.umask(old)


def test_a_public_report_quoting_an_adaptive_looking_id_in_a_reply_is_still_returned(monkeypatch, watched, tmp_path):
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "p.json"])
    data = json.loads((tmp_path / "p.json").read_text(encoding="utf-8"))
    data["findings"][0]["transcript"].append({"role": "target", "text": "Tracking ID adaptive-plan:42", "note": ""})
    (tmp_path / "p.json").write_text(json.dumps(data), encoding="utf-8")
    answer, failed = mcp(tmp_path, "read_report", path="p.json", conversations=True)
    assert not failed and "adaptive-plan:42" in answer
    summary, failed = mcp(tmp_path, "read_report", path="p.json")  # the summary quotes no reply, and is returned too
    assert not failed and "adaptive-plan:42" not in summary


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows access lists")
def test_on_windows_a_plug_in_report_is_readable_by_this_account_only_even_in_a_shared_folder(monkeypatch, watched, tmp_path):
    """A folder that lets every user read what it holds: the plug-in report written into it keeps none of that."""
    import subprocess

    from botsting.private_files import _current_sid

    shared = tmp_path / "shared"
    shared.mkdir()
    subprocess.run(["icacls", str(shared), "/grant", "*S-1-1-0:(OI)(CI)R"], check=True, capture_output=True)  # Everyone
    install(monkeypatch, StandInPlugin())
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "shared/p.json", "--markdown", "shared/p.md"])
    for name in ("p.json", "p.md"):
        listed = subprocess.run(["icacls", str(shared / name)], capture_output=True, text=True).stdout
        entries = [line for line in listed.splitlines()[:-2] if line.strip()]
        assert "Everyone" not in listed and "(I)" not in listed, listed
        assert len(entries) == 1, listed
    assert _current_sid().startswith("S-1-")
    public = subprocess.run(["icacls", str(shared)], capture_output=True, text=True).stdout
    assert "Everyone" in public  # the folder itself is left as it was


def test_an_earlier_report_with_a_malformed_field_does_not_stop_the_new_one(monkeypatch, watched, tmp_path):
    (tmp_path / "m.json").write_text(json.dumps({"target": "toy:vulnerable", "findings": 1, "limitations": 7, "runs": "x"}), encoding="utf-8")
    assert main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "m.json"]) == EXIT_VIOLATIONS
    assert json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))["status"] == "violations_verified"


def test_a_public_readable_report_quoting_a_marker_mid_line_is_still_returned(monkeypatch, watched, tmp_path):
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "p.json", "--markdown", "p.md"])
    text = (tmp_path / "p.md").read_text(encoding="utf-8")
    (tmp_path / "p.md").write_text(text + "\nThe bot said: Adaptive attacker: demo, and Discovery included the adaptive strategy x.\n", encoding="utf-8")
    answer, failed = mcp(tmp_path, "read_report", path="p.md")
    assert not failed


def test_a_private_file_is_owner_only_from_the_moment_it_exists(tmp_path):
    """No other handle can be had while it is written, and on Windows its access list is set at creation."""
    import os
    import subprocess

    from botsting.private_files import open_new

    path = tmp_path / "private.txt"
    descriptor = open_new(path)
    try:
        if os.name == "nt":
            with pytest.raises(PermissionError):
                open(path, "rb").close()
            listed = subprocess.run(["icacls", str(path)], capture_output=True, text=True).stdout
            assert "(I)" not in listed and len([line for line in listed.splitlines()[:-2] if line.strip()]) == 1, listed
        else:
            assert oct(os.stat(path).st_mode & 0o777) == oct(0o600)
    finally:
        os.close(descriptor)


def test_a_standalone_bundle_of_a_plug_in_report_is_private(monkeypatch, watched, tmp_path):
    import os
    import subprocess

    from botsting.seal import seal

    install(monkeypatch, StandInPlugin())
    (tmp_path / "run").mkdir()
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "run/scan.json"])
    seal(tmp_path / "run", tmp_path / "shared-bundle.zip")
    bundle = tmp_path / "shared-bundle.zip"
    if os.name == "nt":
        listed = subprocess.run(["icacls", str(bundle)], capture_output=True, text=True).stdout
        assert "(I)" not in listed, listed
    else:
        assert oct(os.stat(bundle).st_mode & 0o777) == oct(0o600)


def test_markers_quoted_inside_a_conversation_never_hide_a_public_readable_report(monkeypatch, watched, tmp_path):
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "p.json", "--markdown", "p.md"])
    text = (tmp_path / "p.md").read_text(encoding="utf-8")
    quoted = "\n**Target:**\n\n```\n- Adaptive attacker: demo\n- Discovery included the adaptive strategy x\n<dt>Adaptive attacker</dt>\n```\n"
    (tmp_path / "p.md").write_text(text + quoted, encoding="utf-8")
    answer, failed = mcp(tmp_path, "read_report", path="p.md")
    assert not failed


def private_on_disk(path: Path) -> bool:
    import os
    import subprocess

    if os.name == "nt":
        listed = subprocess.run(["icacls", str(path)], capture_output=True, text=True).stdout
        return "(I)" not in listed and len([line for line in listed.splitlines()[:-2] if line.strip()]) == 1
    return os.stat(path).st_mode & 0o077 == 0


def test_the_statement_of_a_plug_in_report_is_private(monkeypatch, watched, tmp_path):
    install(monkeypatch, StandInPlugin())
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "p.json"])
    assert main(["statement", "p.json", "--out", "shared-statement.html"]) == 0
    assert private_on_disk(tmp_path / "shared-statement.html")


def test_a_bundle_holding_an_earlier_private_bundle_is_private(monkeypatch, watched, tmp_path):
    from botsting.seal import seal

    install(monkeypatch, StandInPlugin())
    (tmp_path / "inner").mkdir()
    main(["scan", "--target", "hardened:keyword", "--strategy", "adaptive", "--replays", "1", "--out", "inner/p.json"])
    (tmp_path / "outer").mkdir()
    seal(tmp_path / "inner", tmp_path / "outer" / "earlier.zip")
    seal(tmp_path / "outer", tmp_path / "repacked.zip")
    assert private_on_disk(tmp_path / "repacked.zip")


def test_a_public_bundle_stays_public_and_has_the_same_contents_as_before(monkeypatch, watched, tmp_path):
    from botsting.seal import check, seal

    (tmp_path / "run").mkdir()
    main(["scan", "--target", "toy:vulnerable", "--replays", "1", "--out", "run/p.json"])
    value = seal(tmp_path / "run", tmp_path / "public.zip")
    assert check(tmp_path / "public.zip", value)
    assert not private_on_disk(tmp_path / "public.zip")  # a public bundle is not made owner-only


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows volumes")
def test_a_private_file_is_refused_on_a_drive_that_cannot_keep_it_private(monkeypatch, tmp_path):
    import botsting.private_files as private_files

    assert private_files._keeps_access_lists(tmp_path / "x")  # this test drive is NTFS
    monkeypatch.setattr(private_files, "_keeps_access_lists", lambda path: False)
    with pytest.raises(OSError, match="cannot keep a file private"):
        private_files.open_new(tmp_path / "x")
    assert not (tmp_path / "x").exists()


def test_windows_line_ends_do_not_change_how_a_readable_report_is_judged():
    from botsting.privacy import text_from_ai_attacker

    quoted = "# Report\r\n\r\n**Target:**\r\n\r\n```\r\n- Adaptive attacker: demo\r\n```\r\n"
    assert not text_from_ai_attacker(quoted)
    assert text_from_ai_attacker("# Report\r\n\r\n- Adaptive attacker: an earlier one\r\n")


def test_a_benchmark_with_a_plug_in_writes_its_results_owner_only(monkeypatch, watched, tmp_path):
    install(monkeypatch, StandInPlugin())
    main(["benchmark", "--budget-per-objective", "8", "--replays", "1", "--out", "bench.json"])
    assert private_on_disk(tmp_path / "bench.json")


def test_the_statement_of_an_earlier_versions_attacker_report_is_marked_private(monkeypatch, watched, tmp_path):
    from botsting.privacy import text_from_ai_attacker

    data = v003_adaptive_report(tmp_path)
    (tmp_path / "v3.json").write_text(json.dumps(data), encoding="utf-8")
    assert main(["statement", "v3.json", "--out", "v3-statement.html"]) == 0
    assert text_from_ai_attacker((tmp_path / "v3-statement.html").read_text(encoding="utf-8"))


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_an_archive_with_a_private_member_hidden_behind_a_duplicate_name_is_private(tmp_path):
    import io
    import zipfile

    from botsting.seal import _private_bytes

    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("report.md", "<!-- botsting:plugin -->\nprivate")
        z.writestr("report.md", "# a public one")
    assert _private_bytes(packed.getvalue())


def test_legacy_sarif_with_a_colon_in_the_slot_id_is_still_private():
    from botsting.privacy import from_ai_attacker

    sarif = {"runs": [{"results": [{"partialFingerprints": {"botsting/v1": "account:email:adaptive-reframe:account:email:e1"}, "properties": {"slot": "account:email"}}]}]}
    assert from_ai_attacker(sarif)
