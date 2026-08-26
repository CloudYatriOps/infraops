"""Trust P1.2: identity-bound approvals.

An approval is not just a status flag - it must be identity-bound, tied to
the EXACT action it authorized, and never silently reused for a different
action. This module is the shared, single choke point for that binding -
`Orchestrator.approve`/`reject`/`_apply_generic_policy_gate` all go through
it, so there is exactly one place that decides "does this approval still
cover what's about to run."

Deliberately reuses existing structures: the fingerprint is stored in the
existing `Evidence.raw_output_ref` field (no schema change, no new table),
and `decided_by` reuses whatever identity string the caller already has
(the API layer's `g.api_key_label`, bound to the existing per-request API
key auth - see `api/auth.py`). No new identity/user model is introduced.
"""
from __future__ import annotations

import hashlib
import json

from .models import Task

APPROVAL_EVIDENCE_SOURCE = "approval"


def action_fingerprint(task: Task) -> str:
    """A deterministic fingerprint of exactly what a policy decision (and
    therefore an approval of it) is actually FOR - the `policy_action` +
    `policy_context` pair `PolicyEngine.evaluate()` was given, not the
    whole payload (which may carry unrelated fields agents touch that have
    nothing to do with what was approved - fingerprinting those would
    produce false "changed action" positives)."""
    relevant = {
        "policy_action": task.payload.get("policy_action"),
        "policy_context": task.payload.get("policy_context", {}),
    }
    return hashlib.sha256(json.dumps(relevant, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def latest_approval_fingerprint(task: Task) -> str | None:
    for e in reversed(task.evidence):
        if e.source == APPROVAL_EVIDENCE_SOURCE:
            return e.raw_output_ref
    return None


def approval_still_covers_current_action(task: Task) -> bool:
    """False for a stale approval (recorded for a task state that has
    since changed) or a task that was never actually approved with a
    recorded snapshot - the caller must then re-evaluate policy for real,
    never assume the old approval still applies."""
    if task.approval_status != "APPROVED":
        return False
    recorded = latest_approval_fingerprint(task)
    if recorded is None:
        return False
    return recorded == action_fingerprint(task)
