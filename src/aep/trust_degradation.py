"""Trust P1.4: trust degradation DATA MODEL only.

This module records what a degradation/recovery event WOULD look like -
trigger, affected scope, level transition, evidence, recovery
requirements - so a later phase can wire real automatic degradation
(Trust Architecture Review Part 16/17) onto real data instead of
inventing the schema retroactively.

No function here changes any real trust level, blocks any task, or
touches the orchestrator. It is exactly what the P1 objective asks for:
evidence/state model only, no automatic production behavior yet.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class DegradationEvent:
    trigger: str  # e.g. "rollback_failure", "verification_pass_rate_below_threshold"
    project_id: str
    action_class: str  # the MUTATING_TASK_TYPES-style category this affects, e.g. "dependency_remediate"
    previous_level: str  # "L0".."L5"
    new_level: str
    evidence_refs: list[str]  # Trust Contract / Event / Evidence ids that justify the transition
    recovery_requirements: list[str]  # human-readable, evidence-based conditions to earn the level back
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return {
            "trigger": self.trigger, "project_id": self.project_id, "action_class": self.action_class,
            "previous_level": self.previous_level, "new_level": self.new_level,
            "evidence_refs": self.evidence_refs, "recovery_requirements": self.recovery_requirements,
            "timestamp": self.timestamp,
        }


def record_degradation_event(trigger: str, project_id: str, action_class: str, previous_level: str,
                              new_level: str, evidence_refs: list[str],
                              recovery_requirements: list[str]) -> DegradationEvent:
    """Constructs the record. Deliberately does NOT persist it or apply
    it anywhere - persistence (as an `Event` row, reusing the existing
    audit mechanism, same pattern as every other Trust P0/P1 addition) and
    automatic enforcement are both P2 work per the Trust Architecture
    Review's own priority list."""
    return DegradationEvent(
        trigger=trigger, project_id=project_id, action_class=action_class,
        previous_level=previous_level, new_level=new_level,
        evidence_refs=list(evidence_refs), recovery_requirements=list(recovery_requirements),
    )
