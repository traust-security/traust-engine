"""`traust-engine healthz`: the probe the non-HTTP pods (the engine, the claim workers)
run — the config parsed, the pack loaded and the record store answering a SELECT 1."""

from __future__ import annotations

import contextlib
import io
import shutil
from pathlib import Path

import yaml

from traust_engine.ops import cli

PACK = Path(__file__).parent / "fixtures" / "packs" / "security-source.yaml"


def _core(tmp_path: Path) -> Path:
    path = tmp_path / "core.yaml"
    path.write_text(yaml.safe_dump({"home": str(tmp_path / "store")}))
    shutil.copytree(Path(__file__).parent / "fixtures" / "config", tmp_path, dirs_exist_ok=True)
    return path


def _start(core: Path, pack: Path, *argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(["healthz", "--core", str(core), "--pack", str(pack), *argv])
    return rc, out.getvalue(), err.getvalue()


def test_healthz_answers_ok_when_config_pack_and_store_answer(tmp_path: Path) -> None:
    rc, out, _ = _start(_core(tmp_path), PACK)
    assert rc == 0
    assert out.strip() == "ok"


def test_healthz_refuses_when_the_pack_is_missing(tmp_path: Path) -> None:
    rc, _, err = _start(_core(tmp_path), tmp_path / "no-such-pack.yaml")
    assert rc == 2
    assert err.strip() != ""


def test_healthz_refuses_when_the_config_is_missing(tmp_path: Path) -> None:
    rc, _, err = _start(tmp_path / "no-such-core.yaml", PACK)
    assert rc == 2
    assert err.strip() != ""


def test_healthz_refuses_when_the_record_store_is_unreachable(tmp_path: Path) -> None:
    # a database url whose server is not there: the probe reports unhealthy
    # rather than answering ok
    core = tmp_path / "core.yaml"
    core.write_text(
        yaml.safe_dump(
            {
                "home": str(tmp_path / "store"),
                "database": {"url": "postgresql://127.0.0.1:1/traust_core?connect_timeout=1"},
            }
        )
    )
    rc, _, err = _start(core, PACK)
    assert rc == 2
    assert err.strip() != ""
