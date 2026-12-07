"""What would be published: the built sdist and wheel, read as archives.

The planning client (src/botsting/planning/) is meant to hold seven modules and nothing else: no template, no data
file, no compiled or generated code. Its source is checked by test_planning_boundary.py; this file checks the
archives a release is made of, because a build can put into an archive what the source tree does not show.

It needs the archives, which only a build makes (`python -m build --outdir dist`), so it is skipped unless
BOTSTING_BUILT_ARCHIVES names the folder that holds them. The `built-archives` job in CI builds them, runs this file
and fails if it was skipped. Nothing here is run where the code was written.

This supports a reviewer's own inspection of the release archives; it does not replace it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

import pytest

ROOT = Path(__file__).resolve().parents[1]
WHERE = os.environ.get("BOTSTING_BUILT_ARCHIVES", "")
pytestmark = pytest.mark.skipif(not WHERE, reason="no built archives here: BOTSTING_BUILT_ARCHIVES is not set")

PLANNING = {"__init__.py", "credential.py", "executor.py", "journal.py", "protocol.py", "transport.py", "wiring.py"}
# Names this repository keeps out of itself (its .gitignore says why): business documents, adapters for the owner's
# own systems, authorizations, descriptions of real bots, scan output.
KEPT_OUT = {
    "local",
    "research",
    "reports",
    "PROJECT_BRIEF.md",
    "PLAN.md",
    "botsting.authorizations.json",
    "botsting.targets.json",
}
KEPT_OUT |= {".venv", "__pycache__", ".pytest_cache", ".ruff_cache", ".env", "dist", "build"}


def _one(pattern: str) -> Path:
    folder = Path(WHERE) if Path(WHERE).is_absolute() else ROOT / WHERE
    found = sorted(folder.glob(pattern))
    assert len(found) == 1, f"expected one {pattern} in {folder}, found {[path.name for path in found]}"
    return found[0]


@pytest.fixture(scope="module")
def wheel() -> dict[str, bytes]:
    """Every file in the wheel, by its path in it."""
    with zipfile.ZipFile(_one("botsting-*.whl")) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist() if not info.is_dir()}


@pytest.fixture(scope="module")
def sdist() -> dict[str, bytes]:
    """Every file in the sdist, by its path under the one top folder. A link of any kind is a failure."""
    files: dict[str, bytes] = {}
    with tarfile.open(_one("botsting-*.tar.gz")) as archive:
        for member in archive.getmembers():
            if member.isdir():
                continue
            assert member.isreg(), f"{member.name} is not a plain file"
            top, _, inside = member.name.partition("/")
            assert top.startswith("botsting-") and inside, member.name
            extracted = archive.extractfile(member)
            assert extracted is not None
            files[inside] = extracted.read()
    return files


def test_the_wheel_holds_the_planning_client_as_its_seven_modules_and_nothing_else(wheel):
    inside = {name.removeprefix("botsting/planning/") for name in wheel if name.startswith("botsting/planning/")}
    assert inside == PLANNING
    for name in PLANNING:
        assert wheel[f"botsting/planning/{name}"] == (ROOT / "src" / "botsting" / "planning" / name).read_bytes(), name


def test_the_sdist_holds_the_planning_client_as_its_seven_modules_and_nothing_else(sdist):
    inside = {name.removeprefix("src/botsting/planning/") for name in sdist if name.startswith("src/botsting/planning/")}
    assert inside == PLANNING
    for name in PLANNING:
        assert sdist[f"src/botsting/planning/{name}"] == (ROOT / "src" / "botsting" / "planning" / name).read_bytes(), name
    assert not [name for name in sdist if "planning" in name and not name.startswith(("src/botsting/planning/", "tests/"))]


def test_the_wheel_is_the_package_as_it_is_in_this_commit_and_its_own_metadata(wheel):
    for name, content in wheel.items():
        if name.startswith("botsting/"):
            source = ROOT / "src" / name
            assert source.is_file() and source.read_bytes() == content, f"{name} is not src/{name} of this commit"
        else:
            top = name.split("/")[0]
            assert top.startswith("botsting-") and top.endswith(".dist-info"), f"{name} is neither the package nor its metadata"
    tops = {name.split("/")[0] for name in wheel}
    assert len(tops) == 2 and "botsting" in tops


def test_the_sdist_is_files_of_this_commit_and_its_own_metadata(sdist):
    for name, content in sdist.items():
        if name == "PKG-INFO":
            continue  # written by the build from pyproject.toml and the README
        source = ROOT / name
        assert source.is_file() and source.read_bytes() == content, f"{name} is not a file of this commit as it is here"
    if shutil.which("git") and (ROOT / ".git").exists():
        listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        tracked = set(listed.decode("utf-8").split("\0")) - {""}
        assert set(sdist) - {"PKG-INFO"} <= tracked, sorted(set(sdist) - {"PKG-INFO"} - tracked)


@pytest.mark.parametrize("which", ["wheel", "sdist"])
def test_no_archive_holds_anything_the_repository_keeps_out_or_anything_private_looking(which, request):
    files = request.getfixturevalue(which)
    for name in files:
        parts = PurePosixPath(name).parts
        assert not KEPT_OUT.intersection(parts), name
        last = parts[-1]
        assert not last.endswith((".pyc", ".pyo", ".botsting.json", ".pem", ".key")), name
        assert not last.startswith((".botsting-auth-", "planning-credential", "planning-journal")), name
        for part in parts:
            lowered = part.lower()
            looks_private = any(word in lowered for word in ("secret", "private", "confidential", "credentials", "password"))
            assert not looks_private or part == "private_files.py", name
    # The credential's module is the code that stores one, never a stored one.
    assert not [name for name in files if PurePosixPath(name).name == "credential.py" and "planning" not in name]
