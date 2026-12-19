from __future__ import annotations

import json
import shutil
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from traust_core.v1.context import (
    Config,
    Context,
    LoggingConfig,
    correlation_scope,
    current_correlation,
)
from traust_core.v1.errors import ConflictError
from traust_core.v1.models.identity import IdentitySource, Principal
from traust_core.v1.models.operations import JobResult, OrderRequest, WorkerId
from traust_core.v1.models.vocabulary import ActorKind

from traust_engine.ops import cli
from traust_engine.ops.admission import AdmissionReport
from traust_engine.ops.controller import TickReport
from traust_engine.ops.loop import EngineLoop, PassReport, ShadowReport
from traust_engine.ops.pack import Pack
from traust_engine.ops.runner import Runner
from traust_engine.ops.shadow import Tick

PACK = Path(__file__).parent / "fixtures" / "packs" / "security-source.yaml"
SECRET = "synthetic-secret-never-log"
PRIVATE_URL = f"https://user:{SECRET}@private.example.test/repository"
WORKER = WorkerId("logging-runner")
OPERATOR = Principal(
    identity="operator@example.test",
    kind=ActorKind.HUMAN,
    display="operator",
    verified_by=IdentitySource.OIDC,  # core's submit door asks a verified person
)


def _core_file(
    tmp_path: Path,
    log_file: Path,
    outputs: tuple[str, ...] | None = ("file",),
    level: str = "INFO",
) -> Path:
    path = tmp_path / "core.yaml"
    logging_config: dict[str, object] = {
        "level": level,
        "format": "json",
        "file": str(log_file),
    }
    if outputs is not None:
        logging_config["outputs"] = list(outputs)
    path.write_text(yaml.safe_dump({"home": str(tmp_path / "store"), "logging": logging_config}))
    shutil.copytree(Path(__file__).parent / "fixtures" / "config", tmp_path, dirs_exist_ok=True)
    return path


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _pass_pack(tmp_path: Path) -> Path:
    raw = yaml.safe_load(PACK.read_text())
    raw.pop("route_on")
    path = tmp_path / "pass-pack.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def _secret_pack(tmp_path: Path) -> Path:
    raw = yaml.safe_load(PACK.read_text())
    raw["assets"]["feeds_cache"]["run"] = ["scanner", f"--token={SECRET}", PRIVATE_URL]
    path = tmp_path / "pack.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def test_cli_uses_core_outputs_and_scopes_claimed_execution_without_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "engine.log"
    core_file = _core_file(tmp_path, log_file)
    ops = Context.from_file(core_file).services().ops
    submitted = ops.submit(OrderRequest(asset="feeds_cache", priority=1), OPERATOR)
    assert submitted.id is not None
    queued = ops.admit(
        submitted.id
    )  # core plans a submitted order; the engine's admission tick queues it
    assert queued.id is not None

    def run(
        command: list[str], cancel: object = None, **_: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 9, SECRET, SECRET)

    monkeypatch.setattr("traust_engine.ops.runner._run", run)
    args = ["claim", "--core", str(core_file), "--pack", str(_secret_pack(tmp_path))]
    assert cli.main(args) == 1
    captured = capsys.readouterr()
    assert captured.err == "" and SECRET not in captured.out and PRIVATE_URL not in captured.out

    rows = _rows(log_file)
    engine = [row for row in rows if (row["operation"] or "").startswith("engine.")]
    assert [row["operation"] for row in engine] == [
        "engine.startup",
        "engine.lease",
        "engine.execution",
        "engine.claim",
    ]
    assert [row["outcome"] for row in engine] == ["ready", "claimed", "failed", "completed"]
    execution = engine[2]
    assert (execution["reason"], execution["returncode"], execution["status"]) == (
        "runner-crashed",
        9,
        "failed",
    )
    operation_rows = engine[1:]
    assert len({row["request_id"] for row in operation_rows}) == 1
    assert all(row["order_id"] == str(queued.id) for row in operation_rows[:2])
    assert all(row["run_id"] == str(queued.id) for row in operation_rows[:2])
    assert operation_rows[2]["order_id"] is None and operation_rows[2]["run_id"] is None
    text = log_file.read_text()
    assert all(value not in text for value in (SECRET, PRIVATE_URL, "--token="))

    before = len(rows)
    assert cli.main(args) == 0
    capsys.readouterr()
    later = _rows(log_file)[before:]
    empty = [row for row in later if row["operation"] == "engine.lease"]
    assert len(empty) == 1 and empty[0]["outcome"] == "empty"
    assert empty[0]["order_id"] is None and empty[0]["run_id"] is None
    assert empty[0]["request_id"] != operation_rows[0]["request_id"]


def test_heartbeat_thread_inherits_order_correlation_without_exception_text(tmp_path: Path) -> None:
    log_file = tmp_path / "heartbeat.log"
    context = Context(
        Config(
            home=tmp_path / "home",
            logging=LoggingConfig(level="INFO", file=log_file, outputs=("file",)),
        )
    )
    context.configure_logging("traust_engine")
    services = context.services()
    submitted = services.ops.submit(OrderRequest(asset="feeds_cache", priority=1), OPERATOR)
    assert submitted.id is not None
    queued = services.ops.admit(
        submitted.id
    )  # core plans a submitted order; the engine's admission tick queues it
    assert queued.id is not None
    seen = []

    def heartbeat(*_: object, lease_generation: int) -> None:
        seen.append(current_correlation())
        raise ConflictError(SECRET)

    def slow(
        command: list[str], cancel: object = None, **_: object
    ) -> subprocess.CompletedProcess[str]:
        time.sleep(0.08)
        return subprocess.CompletedProcess(command, 0, "", "")

    services.ops.heartbeat = heartbeat  # type: ignore[method-assign]
    runner = Runner(
        services,
        Pack.load(PACK),
        WORKER,
        lease_for=timedelta(seconds=0.03),
        hosts=("github.com",),
        run=slow,
    )
    with correlation_scope("heartbeat-request", actor_kind=ActorKind.MACHINE):
        done = runner.claim_once()
        assert done is not None and done.id == queued.id
        restored = current_correlation()
        assert restored is not None and restored.order_id is None and restored.run_id is None
    assert seen and seen[0] is not None
    assert (seen[0].request_id, seen[0].order_id, seen[0].run_id) == (
        "heartbeat-request",
        queued.id,
        queued.id,
    )

    rows = _rows(log_file)
    leases = [row for row in rows if row["operation"] == "engine.lease"]
    assert [(row["outcome"], row["order_id"]) for row in leases] == [
        ("claimed", str(queued.id)),
    ]
    heartbeats = [row for row in rows if row["operation"] == "engine.heartbeat"]
    assert len(heartbeats) == 1
    assert (heartbeats[0]["outcome"], heartbeats[0]["reason"]) == (
        "lease_lost",
        "lease_conflict",
    )
    assert heartbeats[0]["request_id"] == "heartbeat-request"
    assert heartbeats[0]["order_id"] == str(queued.id)
    assert SECRET not in log_file.read_text()


def test_recorded_execution_failure_has_no_false_success_or_raw_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "record.log"
    core_file = _core_file(tmp_path, log_file)

    def missing(*_: object, **__: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(f"/{SECRET}/missing")

    monkeypatch.setattr("traust_engine.ops.shadow.subprocess.run", missing)
    args = [
        "record",
        "--core",
        str(core_file),
        "--pack",
        str(PACK),
        "feeds_cache",
        "--",
        f"/{SECRET}/missing",
    ]
    assert cli.main(args) == 2
    captured = capsys.readouterr()
    assert "record failed (FileNotFoundError)" in captured.err
    assert SECRET not in captured.err
    rows = _rows(log_file)
    engine = [row for row in rows if (row["operation"] or "").startswith("engine.")]
    assert [(row["operation"], row["outcome"]) for row in engine] == [
        ("engine.startup", "ready"),
        ("engine.execution", "failed"),
        ("engine.record", "failed"),
    ]
    assert engine[1]["error_type"] == "FileNotFoundError"
    assert engine[1]["order_id"] is not None and engine[2]["order_id"] is None
    assert SECRET not in log_file.read_text()


def test_completion_rejection_emits_one_bounded_execution_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "completion.log"
    core_file = _core_file(tmp_path, log_file)
    ops = Context.from_file(core_file).services().ops
    submitted = ops.submit(OrderRequest(asset="feeds_cache", priority=1), OPERATOR)
    assert submitted.id is not None
    ops.admit(submitted.id)  # core plans a submitted order; the engine's admission tick queues it
    answer = JobResult.partly({SECRET: 1}).model_dump_json()

    def run(
        command: list[str], cancel: object = None, **_: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 4, answer, "")

    monkeypatch.setattr("traust_engine.ops.runner._run", run)
    assert cli.main(["claim", "--core", str(core_file), "--pack", str(PACK)]) == 2
    captured = capsys.readouterr()
    assert "claim failed" in captured.err and SECRET not in captured.err
    rows = _rows(log_file)
    executions = [row for row in rows if row["operation"] == "engine.execution"]
    assert len(executions) == 1
    assert (executions[0]["outcome"], executions[0]["reason"]) == (
        "failed",
        "completion_error",
    )
    assert executions[0]["error_type"] == "ValidationError"
    assert SECRET not in log_file.read_text()


@pytest.mark.parametrize(
    "outputs",
    [("file",), ("stderr",), None],
    ids=["file-only", "stderr-only", "default"],
)
def test_run_once_emits_one_bounded_tick_summary_per_selected_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    outputs: tuple[str, ...] | None,
) -> None:
    log_file = tmp_path / "tick.log"
    core_file = _core_file(tmp_path, log_file, outputs)
    assert (
        cli.main(["run", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))])
        == 0
    )
    captured = capsys.readouterr()
    selected = outputs or ("stderr", "file")
    destinations = []
    if "stderr" in selected:
        destinations.append(captured.err)
    else:
        assert captured.err == ""
    if "file" in selected:
        destinations.append(log_file.read_text())
    else:
        assert not log_file.exists()
    for output in destinations:
        rows = [json.loads(line) for line in output.splitlines()]
        engine = [row for row in rows if (row["operation"] or "").startswith("engine.")]
        assert [row["operation"] for row in engine] == ["engine.startup", "engine.tick"]
        ticks = [row for row in engine if row["operation"] == "engine.tick"]
        assert len(ticks) == 1 and ticks[0]["outcome"] == "completed"
        assert ticks[0]["level"] == "INFO"
        assert "planned:" in ticks[0]["status"] and "withheld:" in ticks[0]["status"]


def test_shadow_once_includes_tick_diagnostics_in_its_terminal_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shadow = ShadowReport(
        tick=TickReport(
            planned=1,
            routed=2,
            unrouted=3,
            refused_again=4,
            stale={"dependent": 5},
            overdue={"scheduled": 6},
            unrunnable=("disabled",),
        ),
        due=(OrderRequest(asset="feeds_cache", priority=10),),
    )
    monkeypatch.setattr(EngineLoop, "shadow_once", lambda _: shadow)
    log_file = tmp_path / "shadow-tick.log"
    core_file = _core_file(tmp_path, log_file, ("file",), level="WARNING")
    assert (
        cli.main(
            ["shadow", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))]
        )
        == 0
    )
    ticks = [row for row in _rows(log_file) if row["operation"] == "engine.tick"]
    assert len(ticks) == 1 and ticks[0]["outcome"] == "completed"
    assert ticks[0]["level"] == "WARNING"
    assert ticks[0]["status"] == (
        "shadow,due:1,remediation:0,planned:1,routed:2,unrouted:3,refused:4,stale:5,"
        "overdue:6,unrunnable:1,"
        "stale_assets:dependent,overdue_assets:scheduled,unrunnable_assets:disabled"
    )


def test_preflight_failure_is_bounded_and_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A pack that fails its schema leaves one line carrying the failure's own words —
    the file and the first rule it broke, where the generic hint once hid them — and
    nothing else: no traceback, a terminal exit, a log without the message."""
    log_file = tmp_path / "preflight.log"
    core_file = _core_file(tmp_path, log_file)
    bad_pack = tmp_path / "bad-pack.yaml"
    bad_pack.write_text("assets: {}")
    assert cli.main(["run", "--once", "--core", str(core_file), "--pack", str(bad_pack)]) == 2
    captured = capsys.readouterr()
    assert "startup failed (ConfigError)" in captured.err
    assert "bad-pack.yaml" in captured.err and "'pack' is a required property" in captured.err
    assert len(captured.err.splitlines()) == 1 and "Traceback" not in captured.err
    rows = _rows(log_file)
    startup = [row for row in rows if row["operation"] == "engine.startup"]
    assert len(startup) == 1
    assert (startup[0]["outcome"], startup[0]["reason"]) == ("failed", "preflight_error")
    assert "'pack' is a required property" not in log_file.read_text()


def test_a_malformed_pack_leaks_no_file_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A pack that is not valid YAML leaves one line naming the file and the break's
    position — and nothing from the file itself: the offending snippet a YAML error's
    message would echo (a credential, a path) never reaches stderr or the log."""
    log_file = tmp_path / "malformed.log"
    core_file = _core_file(tmp_path, log_file)
    bad_pack = tmp_path / "leaky-pack.yaml"
    bad_pack.write_text(f"assets: {{\n  scan: {SECRET}\n")
    assert cli.main(["run", "--once", "--core", str(core_file), "--pack", str(bad_pack)]) == 2
    captured = capsys.readouterr()
    assert "startup failed (ConfigError)" in captured.err
    assert "leaky-pack.yaml" in captured.err and "YAML syntax error at line" in captured.err
    assert SECRET not in captured.err
    assert len(captured.err.splitlines()) == 1 and "Traceback" not in captured.err
    assert SECRET not in log_file.read_text()


def test_router_setup_failure_has_no_false_ready_or_raw_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "router.log"
    core_file = _core_file(tmp_path, log_file)

    def fail_router(_: str) -> object:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(cli, "_router", fail_router)
    assert (
        cli.main(
            [
                "run",
                "--once",
                "--router",
                "private:Router",
                "--core",
                str(core_file),
                "--pack",
                str(PACK),
            ]
        )
        == 2
    )
    captured = capsys.readouterr()
    assert "startup failed (RuntimeError)" in captured.err
    assert SECRET not in captured.err and "Traceback" not in captured.err
    rows = _rows(log_file)
    startup = [row for row in rows if row["operation"] == "engine.startup"]
    assert [(row["outcome"], row["reason"]) for row in startup] == [("failed", "preflight_error")]
    assert SECRET not in log_file.read_text()


def test_real_unrunnable_tick_warns_with_warning_only_logging(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack = _pass_pack(tmp_path)
    data = yaml.safe_load(pack.read_text())
    data["assets"]["disabled"] = {"enabled": False, "trigger": {"every": "24h"}}
    pack.write_text(yaml.safe_dump(data))
    log_file = tmp_path / "unrunnable.log"
    core_file = _core_file(tmp_path, log_file, level="WARNING")
    assert cli.main(["run", "--once", "--core", str(core_file), "--pack", str(pack)]) == 0
    capsys.readouterr()
    ticks = [row for row in _rows(log_file) if row["operation"] == "engine.tick"]
    assert len(ticks) == 1 and ticks[0]["level"] == "WARNING"
    assert "unrunnable_assets:disabled" in ticks[0]["status"]


def test_tick_labels_do_not_log_paths_or_unbounded_names() -> None:
    labels = cli._labels(("normal", f"https://user:{SECRET}@private.test", "x" * 41))
    assert labels == "?|?|normal"
    assert SECRET not in labels


def test_unhealthy_admission_tick_survives_warning_only_logging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        EngineLoop,
        "run_once",
        lambda _: PassReport(requeued=0, tick=TickReport(), admission=AdmissionReport(withheld=1)),
    )
    log_file = tmp_path / "warning.log"
    core_file = _core_file(tmp_path, log_file, level="WARNING")
    assert (
        cli.main(["run", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))])
        == 0
    )
    ticks = [row for row in _rows(log_file) if row["operation"] == "engine.tick"]
    assert len(ticks) == 1 and ticks[0]["level"] == "WARNING"
    assert "withheld:1" in ticks[0]["status"]


def test_deferred_only_tick_is_not_unhealthy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deferrals are designed pacing, not starvation: a tick whose only pressure is
    designed deferrals logs at INFO, not WARNING."""
    monkeypatch.setattr(
        EngineLoop,
        "run_once",
        lambda _: PassReport(
            requeued=0,
            tick=TickReport(),
            admission=AdmissionReport(deferred=3, deferred_by={"repo_state": {"quota": 3}}),
        ),
    )
    log_file = tmp_path / "deferred-only.log"
    core_file = _core_file(tmp_path, log_file, level="WARNING")
    assert (
        cli.main(["run", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))])
        == 0
    )
    # an INFO-level tick leaves nothing in a WARNING-only log: deferred alone is healthy
    assert [row for row in _rows(log_file) if row["operation"] == "engine.tick"] == []


def test_stalled_only_tick_is_unhealthy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An aged deferred order on a lane with no freshness.fail is starvation, not
    designed pacing: the tick logs at WARNING."""
    monkeypatch.setattr(
        EngineLoop,
        "run_once",
        lambda _: PassReport(
            requeued=0,
            tick=TickReport(),
            admission=AdmissionReport(
                deferred=2, stalled=2, deferred_by={"repo_state": {"pacing": 2}}
            ),
        ),
    )
    log_file = tmp_path / "stalled.log"
    core_file = _core_file(tmp_path, log_file, level="WARNING")
    assert (
        cli.main(["run", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))])
        == 0
    )
    ticks = [row for row in _rows(log_file) if row["operation"] == "engine.tick"]
    assert len(ticks) == 1 and ticks[0]["level"] == "WARNING"
    assert "stalled:2" in ticks[0]["status"]


def test_deferred_summary_is_bounded() -> None:
    deferred_by = {f"asset_{c}": {"pacing": 1} for c in "abcdefg"}
    summary = cli._deferred_summary(deferred_by)
    assert summary.endswith("|+2 more")
    assert "asset_f" not in summary
    assert "asset_a:1p/0q" in summary


def test_overdue_tick_is_unhealthy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Starvation signals stay loud: a lane past its freshness SLO logs at WARNING."""
    monkeypatch.setattr(
        EngineLoop,
        "run_once",
        lambda _: PassReport(
            requeued=0,
            tick=TickReport(overdue={"repo_state": 3}),
            admission=AdmissionReport(deferred=3, deferred_by={"repo_state": {"quota": 3}}),
        ),
    )
    log_file = tmp_path / "overdue.log"
    core_file = _core_file(tmp_path, log_file, level="WARNING")
    assert (
        cli.main(["run", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))])
        == 0
    )
    ticks = [row for row in _rows(log_file) if row["operation"] == "engine.tick"]
    assert len(ticks) == 1 and ticks[0]["level"] == "WARNING"


def test_failed_tick_output_does_not_log_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "tick-output.log"
    core_file = _core_file(tmp_path, log_file)

    def fail_output(*_: object, **__: object) -> str:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(Tick, "model_dump_json", fail_output)
    assert (
        cli.main(
            ["shadow", "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))]
        )
        == 2
    )
    assert SECRET not in capsys.readouterr().err
    ticks = [row for row in _rows(log_file) if row["operation"] == "engine.tick"]
    assert [(row["outcome"], row["reason"]) for row in ticks] == [("failed", "tick_error")]
    assert SECRET not in log_file.read_text()


@pytest.mark.parametrize("operation", ["run", "shadow"])
def test_observation_cleanup_failure_is_bounded_and_nonzero(
    operation: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    log_file = tmp_path / "cleanup.log"
    core_file = _core_file(tmp_path, log_file)
    original = Context.repository_observation

    @contextmanager
    def fail_on_exit(core: Context) -> Iterator[Any]:
        with original(core) as observation:
            yield observation
        raise RuntimeError(SECRET)

    monkeypatch.setattr(Context, "repository_observation", fail_on_exit)
    assert (
        cli.main(
            [operation, "--once", "--core", str(core_file), "--pack", str(_pass_pack(tmp_path))]
        )
        == 2
    )
    captured = capsys.readouterr()
    assert "ERROR: tick failed (RuntimeError)" in captured.err
    assert SECRET not in captured.err and "Traceback" not in captured.err
    cleanup = [row for row in _rows(log_file) if row["operation"] == "engine.observation"]
    assert len(cleanup) == 1
    assert (cleanup[0]["outcome"], cleanup[0]["reason"], cleanup[0]["error_type"]) == (
        "failed",
        "cleanup_error",
        "RuntimeError",
    )
    assert SECRET not in log_file.read_text()


def test_unexpected_error_logs_only_debug_frame_locations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "debug.log"
    core_file = _core_file(tmp_path, log_file, level="DEBUG")

    def fail_record(*_: object) -> int:
        raise KeyError(SECRET)

    monkeypatch.setattr(cli, "_record", fail_record)
    assert cli.main(["record", "--core", str(core_file), "--pack", str(PACK), "feeds_cache"]) == 2
    assert "record failed (KeyError)" in capsys.readouterr().err
    text = log_file.read_text()
    assert "frames=" in text and "cli.py:" in text and "KeyError" in text
    assert SECRET not in text


def test_cli_rejections_name_safe_fixes_without_echoing_untrusted_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    core_file = _core_file(tmp_path, tmp_path / "reject.log")
    assert cli.main(["record", "--core", str(core_file), "--pack", str(PACK), "feeds_cache"]) == 2
    assert "give the command after --" in capsys.readouterr().err
    assert cli.main(["record", "--core", str(core_file), "--pack", str(PACK), SECRET]) == 2
    captured = capsys.readouterr()
    assert "check the asset and --repo" in captured.err and SECRET not in captured.err


def test_unclassified_operation_error_is_bounded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "diff.log"
    core_file = _core_file(tmp_path, log_file)
    shadow = tmp_path / "shadow.jsonl"
    shadow.write_text(SECRET)
    assert (
        cli.main(
            [
                "diff",
                "--core",
                str(core_file),
                "--pack",
                str(PACK),
                "--shadow",
                str(shadow),
            ]
        )
        == 2
    )
    captured = capsys.readouterr()
    assert "diff failed (ValidationError)" in captured.err
    assert SECRET not in captured.err and "Traceback" not in captured.err
    rows = _rows(log_file)
    diff = [row for row in rows if row["operation"] == "engine.diff"]
    assert len(diff) == 1
    assert (diff[0]["outcome"], diff[0]["reason"], diff[0]["error_type"]) == (
        "failed",
        "operation_error",
        "ValidationError",
    )
    assert SECRET not in log_file.read_text()
