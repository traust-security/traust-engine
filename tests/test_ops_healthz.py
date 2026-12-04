"""`traust-engine healthz`: the probe the non-HTTP pods (the engine, the claim workers)
run — the config parsed, the pack loaded and the record store standing current
(``Context.pending_db_upgrades() == []``, the read-only channel check), so a store
behind the contract channel reports unhealthy instead of the engine refusing at
startup after the rollout."""

from __future__ import annotations

import contextlib
import io
import shutil
from pathlib import Path

import yaml
from traust_core.v1.context import Context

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


def test_healthz_answers_ok_when_config_pack_and_store_are_current(tmp_path: Path) -> None:
    core = _core(tmp_path)
    _ = Context.from_file(core).database  # bootstrap the local store once, as an open would
    rc, out, _ = _start(core, PACK)
    assert rc == 0
    assert out.strip() == "ok"


def test_healthz_refuses_when_the_store_is_behind_the_contract_channel(
    tmp_path: Path, monkeypatch
) -> None:
    # the blue-green hazard: a probe answering ok on a store the engine would
    # refuse at startup. pending_db_upgrades read-only plans the gap.
    core = _core(tmp_path)
    _ = Context.from_file(core).database  # bootstrap first: the store exists and is behind
    from traust_contracts.v1.migrations import Upgrade

    upgrade = Upgrade("0002_future_change", "a" * 64, ("SELECT 1;",))
    monkeypatch.setattr(Context, "pending_db_upgrades", lambda self: [upgrade])

    rc, out, err = _start(core, PACK)

    assert rc == 2
    assert "pending db upgrade" in err
    assert "0002_future_change" in err
    assert out.strip() == ""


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
