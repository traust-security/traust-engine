"""The claim-once runner over real traust-core services on SQLite: it leases only the pack's
command assets, fills `{param}` tokens from the order, keeps the lease alive while the command
runs and completes the order as the command answered."""

from __future__ import annotations

import contextlib
import io
import json
import os
import queue
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
import yaml
from traust_core.v1.context import Config, Context
from traust_core.v1.errors import ConflictError
from traust_core.v1.models.common import every_item
from traust_core.v1.models.identity import IdentitySource, Principal
from traust_core.v1.models.inventory import RefName
from traust_core.v1.models.operations import (
    OPEN_ORDER_STATES,
    JobResult,
    LaneName,
    ModelName,
    ModelUsage,
    OrderFilter,
    OrderRequest,
    OrderState,
    ProviderName,
    RunOrder,
    SkillName,
    WorkerId,
)
from traust_core.v1.models.values import GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import ActorKind
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

from traust_engine.ops import cli
from traust_engine.ops import runner as runner_module
from traust_engine.ops.pack import Pack
from traust_engine.ops.runner import Runner, UnresolvedParam, argv, runnable

PACK = Path(__file__).parent / "fixtures" / "packs" / "security-source.yaml"
MODELS = Path(__file__).parent / "fixtures" / "config" / "model-registry.yaml"
WORKER = WorkerId("runner-1")
OPERATOR = Principal(
    identity="op@example.com",
    kind=ActorKind.HUMAN,
    display="op",
    verified_by=IdentitySource.OIDC,  # core's submit door asks a verified person
)
HOSTS = ("github.com",)


def _core(tmp_path: Path) -> Path:
    core = tmp_path / "core.yaml"
    core.write_text(yaml.safe_dump({"home": str(tmp_path / "store")}))
    shutil.copytree(Path(__file__).parent / "fixtures" / "config", tmp_path, dirs_exist_ok=True)
    return core


class Commands:
    """Stands in for subprocess: records each argv and answers as told."""

    def __init__(self, stdout: str = "", code: int = 0, delay: float = 0) -> None:
        self.stdout, self.code, self.delay = stdout, code, delay
        self.seen: list[list[str]] = []

    def __call__(
        self, command: list[str], cancel: threading.Event | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.seen.append(command)
        time.sleep(self.delay)
        return subprocess.CompletedProcess(command, self.code, self.stdout, "")


@pytest.fixture
def context(tmp_path: Path) -> Context:
    return Context(Config(home=tmp_path / "home"))


def _submit(
    context: Context, asset: str, priority: int = 1, repo: bool = False, rule: str | None = None
) -> RunOrder:
    services = context.services()
    repository_id = None
    if repo:
        url = HttpsRepoUrl.parse("https://github.com/example/app", HOSTS)
        repository = services.portfolio.register_repository(url, public=True)
        assert repository.id is not None
        # The subject gate an order's submit enforces: a repository registered alone is
        # no subject until its default line is imported (core's onboarding rule).
        services.portfolio.mark_default_branch(repository.id, GitSha("a" * 40), RefName("main"))
        repository_id = repository.id
    request = OrderRequest(asset=asset, priority=priority, repository_id=repository_id, rule=rule)
    submitted = services.ops.submit(request, OPERATOR)
    assert submitted.id is not None
    return services.ops.admit(
        submitted.id
    )  # core plans a submitted order; the engine's admission tick queues it


def _runner(
    context: Context,
    commands: Commands,
    lease: timedelta = timedelta(minutes=5),
    worker: WorkerId = WORKER,
) -> Runner:
    # labels=["llm"]: these tests claim diff_scan orders, the fixture's skill-session
    # stand-in — a host that carries the agent harness, exercising the mirror-affinity
    # mechanics whatever the asset's executor class.
    return Runner(
        context.services(), Pack.load(PACK), worker, lease, HOSTS, run=commands, labels=["llm"]
    )


def test_only_command_assets_are_runnable() -> None:
    pack = Pack.load(PACK)
    assert set(runnable(pack)) == {"feeds_cache", "repo_state"}
    assert "dependency_graph" not in runnable(pack)  # a model role without a command
    # a skill session: a runner pool's job — this engine's image has no agent harness
    assert "diff_scan" not in runnable(pack)
    assert "diff_scan" in runnable(pack, ["llm"])  # a host that carries the harness


def test_only_named_assets_are_runnable() -> None:
    """`claim --asset`: the named assets only, still subject to the label gate — a named
    `llm` asset needs its label too, and the unnamed ones are another pool's."""
    pack = Pack.load(PACK)
    assert runnable(pack, (), ["repo_state"]) == ("repo_state",)
    assert runnable(pack, ["llm"], ["diff_scan", "repo_state"]) == ("repo_state", "diff_scan")


def test_a_disabled_asset_is_not_claimable() -> None:
    raw = yaml.safe_load(PACK.read_text())
    raw["assets"]["diff_scan"]["enabled"] = False
    # the label include does not rescue a disabled asset either
    assert "diff_scan" not in runnable(Pack.model_validate(raw), ["llm"])


def test_an_llm_labeled_order_is_left_for_its_pool(context: Context) -> None:
    """The claim never leases a skill session's order: the engine image has no agent
    CLI, so running one would only crash it. The order stays queued for the runner
    pool whose image carries the harness."""
    _submit(context, "diff_scan", priority=0, repo=True)
    commands = Commands()
    done = Runner(
        context.services(), Pack.load(PACK), WORKER, timedelta(minutes=5), HOSTS, commands
    ).claim_once()
    assert done is None, "the llm-labeled order must not be leased"
    assert commands.seen == []
    ops = context.services().ops
    orders = list(every_item(lambda page: ops.list(OrderFilter(states=OPEN_ORDER_STATES), page)))
    assert [o.asset for o in orders] == ["diff_scan"] and orders[0].state == OrderState.QUEUED


@pytest.mark.parametrize(
    ("stdout", "code", "state", "reason"),
    [
        (JobResult.succeeded().model_dump_json(), 0, OrderState.SUCCEEDED, None),
        (JobResult.partly({"unreachable": 1}).model_dump_json(), 4, OrderState.DEGRADED, None),
        (
            "log line\n" + JobResult.refused("not_found").model_dump_json(),
            5,
            OrderState.REFUSED,
            "not_found",
        ),
        ("plain output", 0, OrderState.SUCCEEDED, None),
        ("", 3, OrderState.FAILED, "runner-crashed"),
    ],
    ids=["succeeded", "degraded", "refused", "plain", "plain failure"],
)
def test_a_claimed_order_is_completed_as_its_command_answered(
    context: Context, stdout: str, code: int, state: OrderState, reason: str | None
) -> None:
    queued = _submit(context, "feeds_cache")
    commands = Commands(stdout, code)
    done = _runner(context, commands).claim_once()
    assert done is not None and done.id == queued.id
    assert (done.state, done.reason, done.lease_holder) == (state, reason, None)
    assert commands.seen == [["python3", "-m", "traust.cli", "feeds", "fetch", "--feed", "all"]]


def test_a_repository_asset_gets_its_url(context: Context) -> None:
    _submit(context, "repo_state", repo=True)
    commands = Commands()
    _runner(context, commands).claim_once()
    assert commands.seen[0][-2:] == ["--repo", "https://github.com/example/app"]


def _with_rule_token(tmp_path: Path) -> Path:
    raw = yaml.safe_load(PACK.read_text())
    raw["assets"]["diff_scan"]["run"] = ["scan", "{repo_url}", "--rule", "{rule}"]
    path = tmp_path / "pack.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def test_a_routed_order_gets_the_rule_that_routed_it(context: Context, tmp_path: Path) -> None:
    _submit(context, "diff_scan", repo=True, rule="rule-3+threat-model-pr")
    commands = Commands()
    runner = Runner(
        context.services(),
        Pack.load(_with_rule_token(tmp_path)),
        WORKER,
        timedelta(minutes=5),
        HOSTS,
        commands,
        labels=["llm"],
    )
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.SUCCEEDED
    assert commands.seen == [
        ["scan", "https://github.com/example/app", "--rule", "rule-3+threat-model-pr"]
    ]


def test_an_order_with_no_rule_cannot_fill_a_rule_token(context: Context, tmp_path: Path) -> None:
    _submit(context, "diff_scan", repo=True)
    commands = Commands()
    runner = Runner(
        context.services(),
        Pack.load(_with_rule_token(tmp_path)),
        WORKER,
        timedelta(minutes=5),
        HOSTS,
        commands,
        labels=["llm"],
    )
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.FAILED
    assert done.reason == "bad_request" and commands.seen == []


def test_a_skill_session_order_is_left_for_its_launcher(context: Context) -> None:
    session = _submit(context, "dependency_graph", priority=0)
    commands = Commands()
    assert _runner(context, commands).claim_once() is None
    assert commands.seen == []
    assert context.services().ops.get(session.id).state == OrderState.QUEUED  # type: ignore[arg-type]


def test_nothing_queued_claims_nothing(context: Context) -> None:
    assert _runner(context, Commands()).claim_once() is None


def test_a_param_the_order_cannot_supply_fails_without_running(context: Context) -> None:
    pack = yaml.safe_load(PACK.read_text())
    pack["assets"]["feeds_cache"]["run"] = ["fetch", "{sha}"]
    spec = Pack.model_validate(pack).assets["feeds_cache"]
    with pytest.raises(UnresolvedParam, match="sha"):
        argv(spec, {"run_id": "x"})


def test_a_token_is_replaced_whole_never_inside_text() -> None:
    raw = yaml.safe_load(PACK.read_text())
    raw["assets"]["feeds_cache"]["run"] = ["echo", "--repo={repo_url}", "{repo_url}", "{run_id}"]
    spec = Pack.model_validate(raw).assets["feeds_cache"]
    got = argv(spec, {"repo_url": "https://github.com/example/app", "run_id": "42"})
    assert got == ["echo", "--repo={repo_url}", "https://github.com/example/app", "42"]


def test_an_unresolved_param_fails_the_order(context: Context, tmp_path: Path) -> None:
    raw = yaml.safe_load(PACK.read_text())
    raw["assets"]["feeds_cache"]["run"] = ["fetch", "{sha}"]
    path = tmp_path / "pack.yaml"
    path.write_text(yaml.safe_dump(raw))
    _submit(context, "feeds_cache")
    commands = Commands()
    runner = Runner(
        context.services(), Pack.load(path), WORKER, timedelta(minutes=5), HOSTS, commands
    )
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.FAILED
    assert done.reason == "bad_request" and commands.seen == []


def test_a_command_that_cannot_start_fails_the_order(context: Context) -> None:
    _submit(context, "feeds_cache")

    def missing(command: list[str], cancel: object = None) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(command[0])

    runner = Runner(
        context.services(), Pack.load(PACK), WORKER, timedelta(minutes=5), HOSTS, missing
    )
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.FAILED
    assert done.reason == "runner-crashed"


def test_the_lease_is_renewed_while_the_command_runs(context: Context) -> None:
    queued = _submit(context, "feeds_cache")
    beats: list[Any] = []
    services = context.services()
    real = services.ops.heartbeat

    renewed = threading.Event()

    def heartbeat(*args: Any, lease_generation: int) -> RunOrder:
        beats.append((*args, lease_generation))
        renewal = real(*args, lease_generation=lease_generation)
        if len(beats) >= 2:
            renewed.set()
        return renewal

    def until_renewed(
        command: list[str], cancel: object = None
    ) -> subprocess.CompletedProcess[str]:
        # runs until two renewals land, not for a fixed time a loaded parallel run can outlast
        assert renewed.wait(10)
        return subprocess.CompletedProcess(command, 0, "", "")

    services.ops.heartbeat = heartbeat  # type: ignore[method-assign]
    # 1.5s: renewals every 0.5s, well inside the lease even when the run is loaded
    runner = Runner(services, Pack.load(PACK), WORKER, timedelta(seconds=1.5), HOSTS, until_renewed)
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.SUCCEEDED and done.id == queued.id
    assert beats and all(
        (b[0], b[1], b[3]) == (queued.id, WORKER, done.lease_generation) for b in beats
    )


def test_a_lost_lease_stops_the_running_command(context: Context) -> None:
    """A lost lease means Core handed the order to a new claim: the command is signalled at
    once (its effects outside Core are not fenced), not left to run to its end."""
    queued = _submit(context, "feeds_cache")
    services = context.services()

    def lost(*args: Any, lease_generation: int) -> RunOrder:
        raise ConflictError("reclaimed")

    signalled: list[bool] = []

    def run(command: list[str], cancel: threading.Event) -> subprocess.CompletedProcess[str]:
        signalled.append(cancel.wait(5))  # the real _run stops the process group here
        return subprocess.CompletedProcess(command, -15, "", "")

    services.ops.heartbeat = lost  # type: ignore[method-assign]
    runner = Runner(services, Pack.load(PACK), WORKER, timedelta(seconds=0.3), HOSTS, run)
    started = time.monotonic()
    done = runner.claim_once()
    assert signalled == [True] and time.monotonic() - started < 3
    assert done is not None and done.id == queued.id and done.state == OrderState.LEASED


def test_the_command_runner_stops_the_whole_group_when_cancelled(tmp_path: Path) -> None:
    """The default runner ends the command and what it started: SIGTERM to its process group,
    SIGKILL after the grace period."""
    child = tmp_path / "child.pid"
    cancel = threading.Event()
    timer = threading.Timer(0.3, cancel.set)
    timer.start()
    started = time.monotonic()
    done = runner_module._run(["sh", "-c", f"sleep 30 & echo $! > {child}; wait"], cancel)
    timer.cancel()
    assert time.monotonic() - started < 5 and done.returncode != 0
    assert _gone(int(child.read_text())), "the command's own child outlived the cancelled run"


def _gone(pid: int) -> bool:
    """Whether a process has exited. A signalled process its parent has not reaped yet is a
    zombie that still answers kill(pid, 0); it has stopped all the same."""
    for _ in range(50):
        state = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True
        )
        if not state.stdout.strip() or state.stdout.strip().startswith("Z"):
            return True
        time.sleep(0.1)
    os.kill(pid, 9)
    return False


def test_a_lost_lease_stops_work_the_command_left_running(tmp_path: Path) -> None:
    """The command exited but left a helper in its group holding its output: a lost lease
    still stops the helper, not only the (already gone) command."""
    helper = tmp_path / "helper.pid"
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    started = time.monotonic()
    runner_module._run(["sh", "-c", f"sleep 30 & echo $! > {helper}; exit 0"], cancel)
    assert time.monotonic() - started < 5
    assert _gone(int(helper.read_text())), "the command's background work survived the lost lease"


def test_a_lost_lease_kills_group_members_that_ignore_term(tmp_path: Path) -> None:
    """A member that ignores SIGTERM and holds no output pipe is still stopped: the group gets
    SIGKILL once the output closes."""
    helper = tmp_path / "helper.pid"
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    script = (
        f"(trap '' TERM; exec >/dev/null 2>&1; sleep 30) & echo $! > {helper}; "
        "trap 'exit 0' TERM; while :; do sleep 0.1; done"
    )
    runner_module._run(["sh", "-c", script], cancel)
    assert _gone(int(helper.read_text())), "a TERM-ignoring member survived the lost lease"


def test_an_interrupted_runner_stops_its_command(tmp_path: Path) -> None:
    """Ctrl-C (or any error) while the command runs: its own session never saw the runner's
    signal, so the runner stops the command's group before the interruption propagates."""
    child = tmp_path / "child.pid"
    interrupted = threading.Event()
    threading.Timer(0.3, interrupted.set).start()
    real_communicate = subprocess.Popen.communicate
    raised: list[bool] = []

    def communicate(self: subprocess.Popen[str], *args: Any, **kwargs: Any) -> Any:
        if interrupted.is_set() and not raised:  # Ctrl-C lands once, mid-wait
            raised.append(True)
            raise KeyboardInterrupt
        return real_communicate(self, *args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(subprocess.Popen, "communicate", communicate)
        started = time.monotonic()
        with pytest.raises(KeyboardInterrupt):
            runner_module._run(
                ["sh", "-c", f"sleep 30 & echo $! > {child}; wait"], threading.Event()
            )
    assert time.monotonic() - started < 5
    assert _gone(int(child.read_text())), "the interrupted run's child kept running"


def test_a_stopped_command_whose_escaped_child_holds_its_output_returns(tmp_path: Path) -> None:
    """A child that left the command's group (its own setsid) keeps the output pipes open after
    the command is killed: the runner closes them rather than waiting on it forever."""
    escaped = tmp_path / "escaped.pid"
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    script = (
        "import os, subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)\n"
        f"open({str(escaped)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(runner_module, "STOP_GRACE", timedelta(seconds=0.5))
        patch.setattr(runner_module, "DRAIN", timedelta(seconds=0.5))
        started = time.monotonic()
        runner_module._run([sys.executable, "-c", script], cancel)
    try:
        assert time.monotonic() - started < 5
    finally:
        os.kill(int(escaped.read_text()), 9)


def test_a_single_shot_claim_exits_on_term() -> None:
    with pytest.raises(SystemExit) as raised:
        cli._terminated(signal.SIGTERM, None)
    assert raised.value.code == 128 + signal.SIGTERM


def test_the_command_runner_returns_a_finished_command_unchanged() -> None:
    done = runner_module._run(["sh", "-c", "echo out; echo err >&2; exit 3"], threading.Event())
    assert (done.returncode, done.stdout, done.stderr) == (3, "out\n", "err\n")


def test_a_failed_heartbeat_keeps_renewing_the_lease(context: Context) -> None:
    """A failed renewal is transient (a locked database, say): renewal continues, or the
    lease lapses while the command still runs and another runner re-runs the order."""
    queued = _submit(context, "feeds_cache")
    beats: list[Any] = []
    services = context.services()
    real = services.ops.heartbeat

    def flaky(*args: Any, lease_generation: int) -> RunOrder:
        beats.append(args)
        if len(beats) == 1:
            raise sqlite3.OperationalError("database is locked")
        return real(*args, lease_generation=lease_generation)

    renewed = threading.Event()

    def until_renewed(
        command: list[str], cancel: object = None
    ) -> subprocess.CompletedProcess[str]:
        # runs until a renewal after the failed one lands (not a fixed sleep: a loaded
        # parallel run can starve the heartbeat thread for a fixed window)
        assert renewed.wait(10)
        return subprocess.CompletedProcess(command, 0, "", "")

    def flaky_then_renew(*args: Any, lease_generation: int) -> RunOrder:
        renewal = flaky(*args, lease_generation=lease_generation)
        renewed.set()
        return renewal

    services.ops.heartbeat = flaky_then_renew  # type: ignore[method-assign]
    # 1.5s: renewals every 0.5s, so the failed first one cannot let the lease lapse under a
    # loaded parallel run before the second lands
    runner = Runner(services, Pack.load(PACK), WORKER, timedelta(seconds=1.5), HOSTS, until_renewed)
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.SUCCEEDED and done.id == queued.id
    assert len(beats) >= 2 and all(b[0] == queued.id and b[1] == WORKER for b in beats)


def test_claim_from_the_cli_runs_one_order_and_exits_with_its_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = _core(tmp_path)
    _submit(Context.from_file(core), "feeds_cache")
    monkeypatch.setattr("traust_engine.ops.runner._run", Commands("", 1))

    def run(*extra: str) -> tuple[int, Any]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["claim", "--core", str(core), "--pack", str(PACK), *extra])
        return rc, json.loads(out.getvalue())

    rc, order = run("--worker", "w1")
    assert (rc, order["state"], order["reason"]) == (1, "failed", "runner-crashed")
    assert run() == (0, {"claimed": None})


def test_claim_given_assets_leases_only_those(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`claim --asset`: the worker leases only the named assets' orders — a pool split
    by asset — and without the flag every asset, as before."""
    core = _core(tmp_path)
    _submit(Context.from_file(core), "feeds_cache")
    _submit(Context.from_file(core), "repo_state", repo=True)
    monkeypatch.setattr("traust_engine.ops.runner._run", Commands())

    def claim(*extra: str) -> tuple[int, Any]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["claim", "--core", str(core), "--pack", str(PACK), *extra])
        return rc, json.loads(out.getvalue())

    rc, order = claim("--asset", "repo_state")
    assert rc == 0 and order["asset"] == "repo_state"
    assert claim("--asset", "repo_state") == (0, {"claimed": None})  # feeds_cache waits
    rc, order = claim()  # no flag: every asset the runner makes
    assert rc == 0 and order["asset"] == "feeds_cache"


def test_a_named_llm_asset_still_needs_its_label(context: Context) -> None:
    """`--asset` and `--label` compose: naming a skill session's asset does not hand its
    orders to a runner without the agent harness — the label gate stands."""
    _submit(context, "diff_scan", priority=0, repo=True)
    commands = Commands()
    narrow = Runner(
        context.services(),
        Pack.load(PACK),
        WORKER,
        timedelta(minutes=5),
        HOSTS,
        commands,
        assets=["diff_scan"],
    )
    assert narrow.claim_once() is None
    assert commands.seen == []
    done = Runner(
        context.services(),
        Pack.load(PACK),
        WORKER,
        timedelta(minutes=5),
        HOSTS,
        commands,
        labels=["llm"],
        assets=["diff_scan"],
    ).claim_once()
    assert done is not None and done.asset == "diff_scan"


def test_a_real_command_is_run_without_a_shell(context: Context) -> None:
    _submit(context, "feeds_cache")
    raw = yaml.safe_load(PACK.read_text())
    answer = JobResult.partly({"unreachable": 1}).model_dump_json()
    raw["assets"]["feeds_cache"]["run"] = [sys.executable, "-c", f"print({answer!r}); exit(4)"]
    runner = Runner(
        context.services(), Pack.model_validate(raw), WORKER, timedelta(minutes=5), HOSTS
    )
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.DEGRADED


def test_old_command_cannot_complete_a_same_worker_reclaim(tmp_path: Path) -> None:
    class Clock:
        at = datetime(2026, 1, 1, tzinfo=UTC)

        def now(self) -> datetime:
            return self.at

    clock = Clock()
    context = Context(Config(home=tmp_path), clock=clock)
    order = _submit(context, "feeds_cache")
    ops = context.services().ops
    lease = timedelta(minutes=5)

    def reclaim_while_running(
        command: list[str], cancel: object = None
    ) -> subprocess.CompletedProcess[str]:
        clock.at += 2 * lease
        replacement = ops.claim(WORKER, lease, order_id=order.id)
        assert replacement is not None and replacement.id == order.id
        return subprocess.CompletedProcess(command, 0, "", "")

    runner = Runner(
        context.services(), Pack.load(PACK), WORKER, lease, HOSTS, reclaim_while_running
    )
    done = runner.claim_once()
    assert done is not None and done.id == order.id
    assert order.id is not None
    current = ops.get(order.id)
    assert current.state == OrderState.LEASED and current.lease_generation == 2


def test_heartbeat_lease_loss_skips_doomed_completion(context: Context) -> None:
    order = _submit(context, "feeds_cache")
    services = context.services()
    completed_calls: list[UUID] = []
    real_complete = services.ops.complete
    heartbeat_seen = threading.Event()

    def lose_lease(*args: Any, **kwargs: Any) -> RunOrder:
        heartbeat_seen.set()
        raise ConflictError("lease belongs to another worker")

    def record_complete(order_id: UUID, *args: Any, **kwargs: Any) -> RunOrder:
        completed_calls.append(order_id)
        return real_complete(order_id, *args, **kwargs)

    services.ops.heartbeat = lose_lease  # type: ignore[method-assign]
    services.ops.complete = record_complete  # type: ignore[method-assign]

    def wait_for_heartbeat(
        command: list[str], cancel: object = None
    ) -> subprocess.CompletedProcess[str]:
        assert heartbeat_seen.wait(timeout=2.0)
        return subprocess.CompletedProcess(command, 0, "", "")

    runner = Runner(
        services,
        Pack.load(PACK),
        WORKER,
        timedelta(milliseconds=60),
        HOSTS,
        wait_for_heartbeat,
    )
    done = runner.claim_once()
    assert done is not None and done.id == order.id
    assert completed_calls == []


def test_reclaimed_order_command_receives_its_generation(context: Context, tmp_path: Path) -> None:
    queued = _submit(context, "feeds_cache")
    first = context.services().ops.claim(WORKER, timedelta(seconds=0), order_id=queued.id)
    assert first is not None
    receipt = tmp_path / "claim"
    pack = yaml.safe_load(PACK.read_text())
    pack["assets"]["feeds_cache"]["run"] = [
        sys.executable,
        "-c",
        "import sys; from pathlib import Path; Path(sys.argv[1]).write_text(' '.join(sys.argv[2:]))",
        str(receipt),
        "{run_id}",
        "{lease_generation}",
    ]
    runner = Runner(
        context.services(), Pack.model_validate(pack), WORKER, timedelta(minutes=5), HOSTS
    )
    done = runner.claim_once()
    assert done is not None and done.state == OrderState.SUCCEEDED and done.id == first.id
    assert done.lease_generation == first.lease_generation + 1
    assert receipt.read_text() == f"{first.id} {done.lease_generation}"


FEEDS = Path(__file__).parent / "fixtures" / "config" / "feeds.yaml"


def test_a_skill_session_with_a_command_runs_with_its_role(
    context: Context, tmp_path: Path
) -> None:
    raw = yaml.safe_load(PACK.read_text())
    raw["assets"]["dependency_graph"]["run"] = [
        "session",
        "--role",
        "{role}",
        "--repo",
        "{repo_url}",
    ]
    raw["assets"]["dependency_graph"]["runner"] = {"labels": ["llm"]}
    pack = Pack.model_validate(raw)
    assert "dependency_graph" in runnable(pack, ["llm"])
    _submit(context, "dependency_graph", priority=0, repo=True)
    commands = Commands()
    done = Runner(
        context.services(), pack, WORKER, timedelta(minutes=5), HOSTS, commands, labels=["llm"]
    ).claim_once()
    assert done is not None and done.state == OrderState.SUCCEEDED
    assert commands.seen == [
        ["session", "--role", "dependency-graph", "--repo", "https://github.com/example/app"]
    ]


def test_a_feed_degraded_by_name_completes_once_the_pack_feeds_are_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = _core(tmp_path)
    answer = JobResult.partly({"kev": 1}).model_dump_json()
    common = ["--core", str(core), "--pack", str(PACK)]

    def claim(*extra: str) -> tuple[int, Any]:
        _submit(Context.from_file(core), "feeds_cache")
        monkeypatch.setattr("traust_engine.ops.runner._run", Commands(answer, 4))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return cli.main(["claim", *common, *extra]), out.getvalue()

    unknown, _ = claim()
    assert unknown == 2  # without the registry, core refuses the feed name as a degraded key
    rc, out = claim("--feeds", str(FEEDS))
    assert (rc, json.loads(out)["state"]) == (4, "degraded")


SESSION = ModelUsage(
    provider=ProviderName("anthropic"),
    model=ModelName("claude-opus-5"),
    occurred_at=datetime(2026, 10, 27, tzinfo=UTC),
    tokens_in=10**6,
    tokens_out=0,
    skill=SkillName("vuln-scan"),
)


@pytest.mark.parametrize(
    ("models", "spend"),
    [(True, [("full-audit", "vuln-scan", Decimal(5))]), (False, [])],
    ids=["priced", "no registry: completed, the gap in its run manifest"],
)
def test_a_session_that_answers_its_usage_settles_it_as_the_orders_spend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    models: bool,
    spend: list[tuple[str, str, Decimal]],
) -> None:
    core = _core(tmp_path)
    request = OrderRequest(asset="feeds_cache", priority=1, lane=LaneName("full-audit"))
    ops = Context.from_file(core).services().ops
    submitted = ops.submit(request, OPERATOR)
    assert submitted.id is not None
    queued = ops.admit(
        submitted.id
    )  # core plans a submitted order; the engine's admission tick queues it
    answer = JobResult.succeeded().model_copy(update={"usage": (SESSION,)}).model_dump_json()
    monkeypatch.setattr("traust_engine.ops.runner._run", Commands(f"session text\n{answer}"))
    argv = ["claim", "--core", str(core), "--pack", str(PACK)]
    with contextlib.redirect_stdout(io.StringIO()):
        assert cli.main([*argv, *(["--models", str(MODELS)] if models else [])]) == 0
    done = Context.from_file(core).services().ops.get(queued.id)
    assert done.state == OrderState.SUCCEEDED
    assert (done.artifact_id is None) is models  # `spend-unpriced` lands in the run manifest
    with Context.from_file(core).unit_of_work(SqlTraustUnitOfWork) as uow:
        events = uow.spend_events.list_for_order(queued.id)
    assert [(e.lane, e.skill, e.cost_usd) for e in events] == spend


def _repository(context: Context, path: str = "example/app") -> UUID:
    url = HttpsRepoUrl.parse(f"https://github.com/{path}", HOSTS)
    repository = context.services().portfolio.register_repository(url, public=True)
    assert repository.id is not None
    # The subject gate an order's submit enforces: a repository registered alone is
    # no subject until its default line is imported (core's onboarding rule).
    context.services().portfolio.mark_default_branch(
        repository.id, GitSha("a" * 40), RefName("main")
    )
    return repository.id


def _order(context: Context, asset: str, repository_id: UUID, priority: int) -> RunOrder:
    request = OrderRequest(asset=asset, priority=priority, repository_id=repository_id)
    ops = context.services().ops
    submitted = ops.submit(request, OPERATOR)
    assert submitted.id is not None
    return ops.admit(
        submitted.id
    )  # core plans a submitted order; the engine's admission tick queues it


def _hold(
    context: Context, order: RunOrder, worker: str, lease_for: timedelta = timedelta(minutes=5)
) -> RunOrder:
    """Lease `order` to `worker` without running it, as a runner mid-command would have."""
    return context.services().ops.start(
        OrderRequest(asset=order.asset, priority=order.priority, repository_id=order.repository_id),
        OPERATOR,
        WorkerId(worker),
        lease_for,
    )


@pytest.mark.parametrize(
    ("holder", "worker", "expected"),
    [
        (None, "b", ("repo_state", "app")),
        ("a", "a", ("diff_scan", "app")),
        ("a", "b", ("repo_state", "other")),
    ],
    ids=[
        "nobody holds it: the first claimer takes it",
        "the holder takes its repository's next order",
        "a runner without the mirror does not steal it",
    ],
)
def test_a_repositorys_orders_stick_to_the_runner_that_holds_it(
    context: Context, holder: str | None, worker: str, expected: tuple[str, str]
) -> None:
    app, other = _repository(context), _repository(context, "example/other")
    held = _order(context, "repo_state", app, priority=0)
    _order(context, "diff_scan", app, priority=1)
    _order(context, "repo_state", other, priority=2)
    if holder is not None:
        _hold(context, held, holder)
    done = _runner(context, Commands(), worker=WorkerId(worker)).claim_once()
    assert done is not None
    assert (done.asset, done.repository_id) == (
        expected[0],
        {"app": app, "other": other}[expected[1]],
    )


def test_every_order_of_a_held_repository_waits(context: Context) -> None:
    app = _repository(context)
    held = _order(context, "repo_state", app, priority=0)
    _order(context, "diff_scan", app, priority=1)
    _hold(context, held, "a")
    commands = Commands()
    assert _runner(context, commands, worker=WorkerId("b")).claim_once() is None
    assert commands.seen == []


def test_a_hold_from_an_asset_the_runner_does_not_make_still_waits(context: Context) -> None:
    """The hold is the repository's, not the asset's: another pack's leased order for it
    keeps this runner off its orders too (the mirror lives on the holder's node)."""
    app = _repository(context)
    held = _order(context, "dependency_graph", app, priority=0)  # not this runner's asset
    _order(context, "diff_scan", app, priority=1)
    _hold(context, held, "a")
    commands = Commands()
    assert _runner(context, commands, worker=WorkerId("b")).claim_once() is None
    assert commands.seen == []


@pytest.mark.parametrize(
    ("free", "expected"),
    [("complete", "diff_scan"), ("expire", "repo_state")],
    ids=["the holder's order completed", "the holder's lease expired"],
)
def test_freeing_the_hold_lets_other_runners_claim(
    context: Context, free: str, expected: str
) -> None:
    app = _repository(context)
    held = _order(context, "repo_state", app, priority=0)
    _order(context, "diff_scan", app, priority=1)
    held = _hold(
        context, held, "a", timedelta(minutes=5) if free == "complete" else timedelta(seconds=0.1)
    )
    if free == "complete":
        assert held.id is not None
        context.services().ops.complete(
            held.id, WorkerId("a"), JobResult.succeeded(), lease_generation=held.lease_generation
        )
    else:
        time.sleep(0.3)  # the lease lapses; the claim sweep requeues it
    done = _runner(context, Commands(), worker=WorkerId("b")).claim_once()
    assert done is not None and done.asset == expected


def test_a_repositorys_orders_wait_while_their_holder_runs(context: Context) -> None:
    app = _repository(context)
    _order(context, "repo_state", app, priority=0)
    _order(context, "diff_scan", app, priority=1)
    running, gate = threading.Event(), threading.Event()

    def gated(command: list[str], cancel: object = None) -> subprocess.CompletedProcess[str]:
        running.set()
        gate.wait()
        return subprocess.CompletedProcess(command, 0, JobResult.succeeded().model_dump_json(), "")

    holder = Runner(
        context.services(),
        Pack.load(PACK),
        WorkerId("a"),
        timedelta(minutes=5),
        HOSTS,
        gated,
        labels=["llm"],
    )
    thread = threading.Thread(target=holder.claim_once)
    thread.start()
    assert running.wait(5)  # the holder leased repo_state and started its command
    commands = Commands()
    assert _runner(context, commands, worker=WorkerId("b")).claim_once() is None
    assert commands.seen == []
    gate.set()
    thread.join(5)
    done = _runner(context, commands, worker=WorkerId("b")).claim_once()
    assert done is not None and done.asset == "diff_scan"


def test_a_pair_still_waiting_for_admission_is_not_taken_over(context: Context) -> None:
    """Reaching past a held repository must not lease a pair's planned order (its budget gate)
    when a later queued order shares the pair."""
    app, other = _repository(context), _repository(context, "example/other")
    held = _order(context, "repo_state", app, priority=0)
    _order(context, "diff_scan", app, priority=1)  # the top queued order: waits for the holder
    _hold(context, held, "a")
    planned = context.services().ops.plan(
        OrderRequest(asset="diff_scan", priority=1, repository_id=other), OPERATOR
    )
    _order(context, "diff_scan", other, priority=1)  # submit does not dedupe a planned pair
    commands = Commands()
    assert _runner(context, commands, worker=WorkerId("b")).claim_once() is None
    assert commands.seen == []
    assert context.services().ops.get(planned.id).state == OrderState.PLANNED


def test_a_claim_never_recreates_an_order_another_runner_completed(context: Context) -> None:
    """The lease is one bounded claim, never a `start`: an order another runner completed
    cannot be re-created and re-run, whatever happens around this runner's claim. The
    pre-walk's mid-listing race — a victim completed between the listing and the
    takeover — is gone with the listing itself."""
    app = _repository(context)
    held = _order(context, "repo_state", app, priority=0)
    _order(context, "diff_scan", app, priority=1)  # the top queued order: waits for the holder
    victim = _order(context, "repo_state", _repository(context, "example/other"), priority=2)
    _hold(context, held, "a")
    services = context.services()
    claim = services.ops.claim(WorkerId("a"), timedelta(minutes=5), None, order_id=victim.id)
    assert claim is not None and claim.id is not None
    services.ops.complete(
        claim.id, WorkerId("a"), JobResult.succeeded(), lease_generation=claim.lease_generation
    )

    def no_start(*args: Any, **kw: Any) -> RunOrder:
        raise AssertionError("the runner leases through claim; start would re-create a pair")

    services.ops.start = no_start  # type: ignore[method-assign]
    commands = Commands()
    assert _runner(context, commands, worker=WorkerId("b")).claim_once() is None
    assert commands.seen == []
    assert services.ops.get(victim.id).state == OrderState.SUCCEEDED
    assert services.ops.get(held.id).state == OrderState.LEASED


def test_the_claim_loop_stops_on_term(tmp_path: Path) -> None:
    """`--loop` exits cleanly on SIGTERM: the signal sets the stop flag, the idle
    backoff wakes immediately, and the process answers 0 — not a kill mid-iteration
    that strands the running order until its lease lapses."""
    core = _core(tmp_path)
    common = ["--core", str(core), "--pack", str(PACK)]
    # An empty queue and a long idle backoff: without the flag the loop would
    # sit in its backoff for minutes, ignoring the signal.
    proc = subprocess.Popen(
        [sys.executable, "-m", "traust_engine.ops.cli", "claim", "--loop", "--idle", "1h", *common],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # The loop is up once it has answered one empty queue (its first
        # {"claimed": null}); a reader thread keeps the pipe draining.
        lines: queue.Queue[str] = queue.Queue()

        def drain() -> None:
            for line in proc.stdout:
                lines.put(line)

        threading.Thread(target=drain, daemon=True).start()
        line = lines.get(timeout=100)
        assert line.strip().startswith('{"claimed"'), f"unexpected first line: {line!r}"
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=30)
        assert rc == 0, f"exit {rc}: {proc.stderr.read()}"
        # The idle backoff (1h) was interrupted by the signal, not waited
        # out, and no further claim ran after it.
        assert lines.empty()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def test_claim_from_the_cli_reports_lost_lease_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = _core(tmp_path)
    ctx = Context.from_file(core)
    order = _submit(ctx, "feeds_cache")
    assert order.id is not None

    def reclaim_mid_run(
        command: list[str], cancel: object = None
    ) -> subprocess.CompletedProcess[str]:
        ops = Context.from_file(core).services().ops
        with SqlTraustUnitOfWork(Context.from_file(core).database) as uow:
            row = uow.run_orders.get(order.id)
            uow.run_orders.update(
                row.model_copy(update={"lease_expires_at": datetime(2000, 1, 1, tzinfo=UTC)})
            )
            uow.commit()
        reclaimed = ops.claim(WorkerId("other-worker"), timedelta(minutes=5), order_id=order.id)
        assert reclaimed is not None and reclaimed.lease_generation == 2
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("traust_engine.ops.runner._run", reclaim_mid_run)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["claim", "--core", str(core), "--pack", str(PACK), "--worker", "w1"])
    assert rc == cli.LEASE_LOST_EXIT  # retryable: not 2, the startup/operation-error code
    assert json.loads(out.getvalue()) == {"claimed": str(order.id), "lease_lost": True}
    current = Context.from_file(core).services().ops.get(order.id)
    assert current.state == OrderState.LEASED and current.lease_generation == 2


def test_claim_loop_survives_lost_lease_and_runs_next_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = _core(tmp_path)
    ctx = Context.from_file(core)
    first = _submit(ctx, "feeds_cache")
    second = _submit(ctx, "feeds_cache")
    assert first.id is not None and second.id is not None
    calls = 0

    def run_cmd(command: list[str], cancel: object = None) -> subprocess.CompletedProcess[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            ops = Context.from_file(core).services().ops
            with SqlTraustUnitOfWork(Context.from_file(core).database) as uow:
                row = uow.run_orders.get(first.id)
                uow.run_orders.update(
                    row.model_copy(update={"lease_expires_at": datetime(2000, 1, 1, tzinfo=UTC)})
                )
                uow.commit()
            reclaimed = ops.claim(WorkerId("other-worker"), timedelta(minutes=5), order_id=first.id)
            assert reclaimed is not None
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("traust_engine.ops.runner._run", run_cmd)
    # Stop the loop cleanly after the queue drains ({"claimed": null}).
    real_wait = threading.Event.wait

    def stop_on_idle(self: threading.Event, timeout: float | None = None) -> bool:
        if timeout == 60.0:
            self.set()
            return True
        return real_wait(self, timeout)

    monkeypatch.setattr(threading.Event, "wait", stop_on_idle)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(
            [
                "claim",
                "--loop",
                "--idle",
                "1m",
                "--core",
                str(core),
                "--pack",
                str(PACK),
                "--worker",
                "w1",
            ]
        )
    assert rc == 0
    records = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert records[0] == {"claimed": str(first.id), "lease_lost": True}
    assert records[1]["id"] == str(second.id) and records[1]["state"] == "succeeded"
    assert records[2] == {"claimed": None}


def test_crash_detail_is_a_bounded_redacted_stderr_tail() -> None:
    noisy = "x" * (runner_module.STDERR_TAIL * 3)
    stderr = f"{noisy}\nTraceback: boom\ntoken=ghp_{'a' * 24}\n"
    done = subprocess.CompletedProcess(["fixture-command"], 2, "", stderr)
    detail = runner_module.crash_detail(done)
    assert detail is not None
    assert len(detail) <= runner_module.STDERR_TAIL
    assert "Traceback: boom" in detail
    assert "ghp_" not in detail and "[redacted]" in detail


def test_crash_detail_is_none_when_the_command_answered() -> None:
    answered = subprocess.CompletedProcess(
        ["fixture-command"], 3, JobResult.failed("runner-crashed").model_dump_json(), "boom\n"
    )
    assert runner_module.crash_detail(answered) is None
    silent = subprocess.CompletedProcess(["fixture-command"], 0, "done", "")
    assert runner_module.crash_detail(silent) is None


def test_crash_detail_masks_environment_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAUST_TEST_API_TOKEN", "synthetic-env-credential-value-9f8e7d6c5b")
    done = subprocess.CompletedProcess(
        ["fixture-command"], 2, "", "auth failed for synthetic-env-credential-value-9f8e7d6c5b\n"
    )
    detail = runner_module.crash_detail(done, ["fixture-command"])
    assert detail is not None
    assert "synthetic-env-credential-value-9f8e7d6c5b" not in detail
    assert "[redacted]" in detail


@pytest.mark.parametrize("argv", [["--token", "abcd1234zz"], ["--token=abcd1234zz"]])
def test_crash_detail_masks_exact_name_flags_inline_and_separated(argv: list[str]) -> None:
    done = subprocess.CompletedProcess(
        ["fixture-command", *argv], 2, "", "fatal: abcd1234zz rejected\n"
    )
    detail = runner_module.crash_detail(done, ["fixture-command", *argv])
    assert detail is not None
    assert "abcd1234zz" not in detail


def test_crash_detail_masks_a_multiword_separated_flag_value() -> None:
    argv = ["--password", "two word secret"]
    done = subprocess.CompletedProcess(
        ["fixture-command", *argv], 2, "", "auth failed: two word secret\n"
    )
    detail = runner_module.crash_detail(done, ["fixture-command", *argv])
    assert detail is not None
    assert "two word secret" not in detail


def test_crash_detail_is_bounded_in_bytes_not_characters() -> None:
    stderr = "é" * 5000 + "\nfatal: boom\n"
    done = subprocess.CompletedProcess(["fixture-command"], 2, "", stderr)
    detail = runner_module.crash_detail(done)
    assert detail is not None
    assert len(detail.encode("utf-8")) <= runner_module.STDERR_TAIL
    assert "fatal: boom" in detail


def test_crash_detail_never_leaves_a_credential_straddling_the_cut() -> None:
    stderr = "A" * (runner_module.STDERR_TAIL - 5) + " ghp_" + "b" * 30 + "\n"
    done = subprocess.CompletedProcess(["fixture-command"], 2, "", stderr)
    detail = runner_module.crash_detail(done)
    assert detail is not None
    assert "ghp_" + "b" * 30 not in detail
    assert "ghp_" not in detail


def test_lifecycle_detail_is_one_printable_line() -> None:
    from traust_engine.ops import events

    line = events._one_line("\x1b[31mred\x1b[0m\a bell\rcarriage\nnewline\ttab")
    assert "\x1b" not in line and "\a" not in line
    assert "\r" not in line and "\n" not in line
    assert line == "red bell carriage newline tab"
