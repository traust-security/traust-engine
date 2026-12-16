"""Admission: one pass over the planned orders per tick, most important first."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from uuid import UUID

import pydantic
from traust_core.v1.context import Clock, OpsService, SpendService
from traust_core.v1.models.base import Model
from traust_core.v1.models.common import every_item
from traust_core.v1.models.operations import (
    AssetName,
    Budget,
    BudgetVerdict,
    LaneName,
    OrderFilter,
    OrderReason,
    OrderState,
    RunOrder,
)

from traust_engine.ops.pack import AssetSpec, Pack, Quota

# A planned order deferred by pacing or quota that has waited this long is
# starving, whatever its lane's freshness posture: the paced routed lanes
# (diff_scan_quarterly) omit freshness.fail by design, and a pack may omit it
# anywhere else, so age is the one signal that cannot fall through the gap.
# Deliberately engine-wide and explicit; per-lane admission SLOs belong in the
# pack schema, not here.
ADMISSION_STALL_AFTER = timedelta(days=14)


class AdmissionReport(Model):
    admitted: int = 0
    awaiting_approval: int = 0
    withheld: int = 0
    deferred: int = 0
    # Deferred planned orders older than ADMISSION_STALL_AFTER: design-starved
    # work, not designed pacing. Lanes without `freshness.fail` never reach
    # `_overdue()`, so without this count a persistently deferred paced lane
    # (diff_scan_quarterly, or a pack that omits freshness.fail entirely) would
    # vanish from warning-only logs.
    stalled: int = 0
    # Why the deferrals happened, per asset: {"asset": {"pacing": n, "quota": m}}. The
    # tick's own status line only carries the fleet-wide count; this breakdown is what
    # names the binding constraint per lane (pacing is the per-tick slice, quota the
    # shared fetch bucket). Empty when nothing deferred.
    deferred_by: dict[str, dict[str, int]] = pydantic.Field(default_factory=dict)


@dataclass
class TokenBucket:
    """Refills `per_hour` tokens an hour, holding at most an hour's worth."""

    per_hour: int
    tokens: float
    at: datetime

    def take(self, now: datetime) -> bool:
        refill = (now - self.at).total_seconds() * self.per_hour / 3600
        self.tokens, self.at = min(self.per_hour, self.tokens + refill), now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class Admission:
    def __init__(
        self,
        pack: Pack,
        ops: OpsService,
        spend: SpendService,
        clock: Clock,
        assets: Collection[AssetName] | None = None,
    ) -> None:
        self._pack = pack
        self._ops = ops
        self._spend = spend
        self._clock = clock
        self._buckets: dict[str, TokenBucket] = {}
        # None: every planned order is this engine's to admit. A set (`run --asset`):
        # the pass was narrowed to those assets, and another engine's planned orders
        # wait untouched for their own admission — except one for an asset the pack lacks
        # or disables, which any engine withholds (see admit).
        self._assets = None if assets is None else frozenset(assets)

    def admit(self, hosts: Mapping[UUID, str]) -> AdmissionReport:
        """Admit, hold for approval, withhold (budget) or defer (pacing, quota) each planned
        order; `hosts` maps repository ids to forge hosts for the quota buckets."""
        now = self._clock.now()
        planned = every_item(lambda p: self._ops.list(OrderFilter(states=(OrderState.PLANNED,)), p))
        budgets: dict[LaneName, BudgetVerdict] = {}
        committed: dict[LaneName, Decimal] = {}
        paced: Counter[AssetName] = Counter()
        report = Counter[str]()
        deferrals: Counter[tuple[str, str]] = Counter()
        for order in sorted(planned, key=lambda o: (o.priority, o.created_at)):
            asset = AssetName(order.asset)
            spec = self._pack.assets.get(asset)
            if spec is None or not spec.enabled:
                # first, whatever the selection: a pack that lacks or disables the asset
                # never runs its orders, and a fully split deployment leaves no engine
                # that was given them — any pass may withhold the stray order
                self._ops.withhold(order.id, OrderReason.ASSET_NOT_IN_PACK)
                report["withheld"] += 1
                continue
            if self._assets is not None and asset not in self._assets:
                # another engine's planned order: left untouched for its own admission
                continue
            verdict = self._verdict(order, spec, budgets, committed)
            pacing, quota = spec.admission.pacing, spec.admission.quota
            if verdict is not None and verdict.binding:
                self._ops.withhold(order.id, OrderReason.BUDGET_OVER, verdict)
                report["withheld"] += 1
                continue
            if pacing and paced[asset] >= pacing.per_tick:
                report["deferred"] += 1
                deferrals[(asset, "pacing")] += 1
                if order.created_at is not None and now - order.created_at > ADMISSION_STALL_AFTER:
                    report["stalled"] += 1
                continue
            if quota and not self._token(quota, order, hosts, now):
                report["deferred"] += 1
                deferrals[(asset, "quota")] += 1
                if order.created_at is not None and now - order.created_at > ADMISSION_STALL_AFTER:
                    report["stalled"] += 1
                continue
            if spec.admission.approval:
                self._ops.request_approval(order.id)
                report["awaiting_approval"] += 1
            else:
                self._ops.admit(order.id, verdict)
                report["admitted"] += 1
            paced[asset] += 1
            if verdict is not None and verdict.estimate_usd is not None:
                committed[verdict.lane] = verdict.estimate_usd
        deferred_by: dict[str, dict[str, int]] = {}
        for (asset_name, reason), count in deferrals.items():
            deferred_by.setdefault(str(asset_name), {})[reason] = count
        return AdmissionReport(**report, deferred_by=deferred_by)

    def _verdict(
        self,
        order: RunOrder,
        spec: AssetSpec,
        budgets: dict[LaneName, BudgetVerdict],
        committed: Mapping[LaneName, Decimal],
    ) -> BudgetVerdict | None:
        """This order's verdict on top of what the tick already admitted in its lane; orders
        share the lane budget in priority order, and unknown cost never binds."""
        estimate = spec.admission.estimate_usd
        if order.lane is None or estimate is None:
            return None
        lane = LaneName(order.lane)
        if lane not in budgets:
            budgets[lane] = self._spend.check_budget(lane, Decimal(0))
        base = budgets[lane]
        total = committed.get(lane, Decimal(0)) + estimate
        if base.budget_usd is None or base.enforcement is None:
            return base.model_copy(update={"estimate_usd": total})
        budget = Budget(lane=lane, monthly_usd=base.budget_usd, enforcement=base.enforcement)
        return budget.verdict(base.spent_usd, total)

    def _token(
        self, quota: Quota, order: RunOrder, hosts: Mapping[UUID, str], now: datetime
    ) -> bool:
        host = hosts.get(order.repository_id, "") if order.repository_id else ""
        full = TokenBucket(quota.per_hour, quota.per_hour, now)
        return self._buckets.setdefault(quota.bucket(host), full).take(now)
