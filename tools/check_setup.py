"""Exercise only editor project files, in an empty directory, with an installed CLI."""

import json
import subprocess
import tempfile
from pathlib import Path
from time import perf_counter


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:

        def run(*args: str, expected: int = 0) -> str:
            result = subprocess.run(
                ["botsting", *args],
                cwd=folder,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode != expected:
                raise RuntimeError(f"{args} returned {result.returncode}, expected {expected}")
            return result.stdout

        start = perf_counter()
        preview = run("setup", "--all", "--format", "json", "--strict", expected=1)
        elapsed = perf_counter() - start
        if list(Path(folder).iterdir()):
            raise RuntimeError("Preview wrote to the project")
        agents = ("claude", "codex", "cursor", "antigravity")
        if [r["agent"] for r in json.loads(preview)["editors"]] != list(agents):
            raise RuntimeError("Incomplete editor coverage")
        baseline = Path(folder) / "baseline.json"
        baseline.write_text(preview, encoding="utf-8")
        for agent in agents:
            run("connect", "--agent", agent, "--scope", "project")
            if "unchanged" not in run("connect", "--agent", agent, "--scope", "project"):
                raise RuntimeError(f"Second write for {agent}")
        compare = ("setup", "--all", "--format", "json", "--strict", "--baseline", baseline.name)
        after = run(*compare, expected=1)
        if len(json.loads(after)["changes"]) != len(agents):
            raise RuntimeError("Expected four changes")
        baseline.write_text(after, encoding="utf-8")
        run(*compare)
        if run("setup", "--all", "--format", "html").count("<details open>") != len(agents):
            raise RuntimeError("Incomplete HTML report")
        print(f"Four project formats passed. First preview {elapsed:.2f}s. Editors not launched.")


if __name__ == "__main__":
    main()
