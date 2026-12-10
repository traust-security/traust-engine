"""A test session leaves nothing of its own behind in the temp directory."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The suite's only temp-dir prefix: conftest's config home, made at import.
SUITE_PREFIXES = ("traust-test-cfg-",)


def test_a_session_removes_its_temp_dirs(tmp_path: Path) -> None:
    """The conftest's config home is gone when a session ends. The child session collects the
    whole suite (importing conftest and running its teardown) without depending on any one
    test, in its own TMPDIR so other suites running at the same time can't show up."""
    private = tmp_path / "tmpdir"
    private.mkdir()
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("PYTEST_", "COV_CORE_"))
    }
    env["TMPDIR"] = str(private)
    child = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--collect-only",
            "tests",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert child.returncode == 0, child.stdout + child.stderr
    assert "tests collected" in child.stdout, child.stdout
    leftovers = sorted(p.name for p in private.iterdir() if p.name.startswith(SUITE_PREFIXES))
    assert leftovers == []
