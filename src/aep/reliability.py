"""Trust P1.3: reliability instrumentation.

Pure computation over caller-supplied outcome lists - no ML score, no
fabricated percentage. Every metric shares the same shape: below its
minimum sample size it reports `INSUFFICIENT_DATA` with `value=None`,
never a manufactured 0%/100%. Callers are responsible for sourcing the
real outcome data (from `Event`/`Task`/`DeploymentRecord` rows) - this
module does not query the database itself, keeping it trivially testable
and reusable from the API layer without a live Postgres connection.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

MIN_SAMPLE_SIZE = 10


@dataclass
class MetricResult:
    name: str
    status: str  # "MEASURED" | "INSUFFICIENT_DATA"
    value: Optional[float]  # a 0.0-1.0 rate, or seconds for a duration metric; None if insufficient
    denominator: int
    window: str
    min_sample_size: int = MIN_SAMPLE_SIZE

    def to_dict(self) -> dict:
        return {
            "name": self.name, "status": self.status, "value": self.value,
            "denominator": self.denominator, "window": self.window,
            "min_sample_size": self.min_sample_size,
        }


def _rate(name: str, outcomes: Sequence[bool], window: str = "unspecified",
          min_sample_size: int = MIN_SAMPLE_SIZE) -> MetricResult:
    n = len(outcomes)
    if n < min_sample_size:
        return MetricResult(name=name, status="INSUFFICIENT_DATA", value=None,
                             denominator=n, window=window, min_sample_size=min_sample_size)
    value = sum(1 for o in outcomes if o) / n
    return MetricResult(name=name, status="MEASURED", value=value, denominator=n, window=window,
                         min_sample_size=min_sample_size)


def false_positive_rate(suppressed_as_fp: Sequence[bool], window: str = "rolling_90d") -> MetricResult:
    """Denominator: findings with a real suppression decision recorded
    (`security/suppressions.py`). `True` = confirmed false positive."""
    return _rate("false_positive_rate", suppressed_as_fp, window)


def verification_pass_rate(outcomes: Sequence[bool], window: str = "rolling_30d") -> MetricResult:
    """Denominator: verification attempts (Trust Contract `verified`
    checks that actually ran), not raw findings."""
    return _rate("verification_pass_rate", outcomes, window)


def auto_fix_success_rate(outcomes: Sequence[bool], window: str = "rolling_30d") -> MetricResult:
    """Denominator: L2 remediation attempts. `True` = confirmed resolved
    on independent rescan."""
    return _rate("auto_fix_success_rate", outcomes, window)


def rollback_success_rate(outcomes: Sequence[bool], window: str = "rolling_90d") -> MetricResult:
    """Denominator: rollbacks actually triggered - a rare event, so this
    is the metric most likely to sit at INSUFFICIENT_DATA in a young
    deployment; never report 100% from zero rollbacks having happened."""
    return _rate("rollback_success_rate", outcomes, window, min_sample_size=5)


def production_failure_rate(outcomes: Sequence[bool], window: str = "rolling_90d") -> MetricResult:
    """Denominator: deployments. `True` = caused a production incident."""
    return _rate("production_failure_rate", outcomes, window)


def verification_escape_rate(outcomes: Sequence[bool], window: str = "rolling_90d") -> MetricResult:
    """Denominator: production incidents. `True` = verification should
    have caught this but didn't."""
    return _rate("verification_escape_rate", outcomes, window, min_sample_size=5)


def autonomous_action_failure_rate(outcomes: Sequence[bool], window: str = "rolling_30d") -> MetricResult:
    """Denominator: L4/L5 autonomous actions only - never mixed with
    human-approved (L2 REQUIRE_APPROVAL) actions, which have a different
    risk profile."""
    return _rate("autonomous_action_failure_rate", outcomes, window)


def policy_violation_rate(outcomes: Sequence[bool], window: str = "rolling_30d") -> MetricResult:
    """Denominator: all attempted actions evaluated by PolicyEngine.
    `True` = the action was denied/blocked by policy."""
    return _rate("policy_violation_rate", outcomes, window)


def mean_remediation_time(durations_seconds: Sequence[float], window: str = "rolling_30d",
                           min_sample_size: int = MIN_SAMPLE_SIZE) -> MetricResult:
    """Denominator: resolved tasks with a real created_at -> resolved_at
    span. Unlike the rate metrics, this is a duration (seconds), not a
    0.0-1.0 fraction - still None/INSUFFICIENT_DATA below the threshold,
    never a fabricated duration."""
    n = len(durations_seconds)
    if n < min_sample_size:
        return MetricResult(name="mean_remediation_time", status="INSUFFICIENT_DATA", value=None,
                             denominator=n, window=window, min_sample_size=min_sample_size)
    value = sum(durations_seconds) / n
    return MetricResult(name="mean_remediation_time", status="MEASURED", value=value,
                         denominator=n, window=window, min_sample_size=min_sample_size)


ALL_METRICS = (
    false_positive_rate, verification_pass_rate, auto_fix_success_rate, rollback_success_rate,
    mean_remediation_time, production_failure_rate, verification_escape_rate,
    autonomous_action_failure_rate, policy_violation_rate,
)
