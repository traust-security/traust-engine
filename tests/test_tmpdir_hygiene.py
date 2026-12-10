"""A test session leaves nothing of its own behind in the temp directory."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Every temp-dir prefix the suite creates.
SUITE_PREFIXES = ("traust-test-cfg-",)


def test_a_session_removes_its_temp_dirs(tmp_path: Path) -> None:
    """A child session gets its own TMPDIR, so other suites running at the same time can't
    show up as leftovers; anything with a suite prefix still there afterwards leaked."""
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
            "tests/test_config_resolution.py::test_engine_ships_no_config",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert child.returncode == 0, child.stdout + child.stderr
    leftovers = sorted(p.name for p in private.iterdir() if p.name.startswith(SUITE_PREFIXES))
    assert leftovers == []
