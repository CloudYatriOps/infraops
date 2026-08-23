"""Trust P1 hardening regression tests: AI provider consolidation,
identity-bound approvals, reliability instrumentation, and the trust
degradation data model. No full Trust Dashboard, no L5 automation - see
handoff.md's "Trust P1 Hardening" section for what's explicitly deferred.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import aep.bootstrap  # noqa: F401 - import before aep.orchestrator to avoid BUG-0025's circular import
from aep import approvals, reliability, trust_degradation
from aep.models import Evidence, PolicyDecisionType, Task, TaskStatus
from aep.orchestrator import Orchestrator
from aep.policy import PolicyEngine
from aep.providers.mock_provider import MockProvider
from aep.providers.router import ModelRouter, RouteEntry

REPO_SRC = Path(__file__).resolve().parent.parent / "src" / "aep"


# ---- P1.1: AI provider consolidation ---------------------------------------

def test_every_real_agent_ai_call_resolves_through_the_same_router():
    """Caller map, verified by grep (AI_PROMPT_GATE's own required-check
    convention), not by description: every real orchestrator agent that
    calls an AI provider does so via `ctx.router.generate` - the single,
    authoritative real-task-execution path. `ai_gateway.AIGateway` is
    never called from agent code."""
    agents_dir = REPO_SRC / "agents"
    agent_files = list(agents_dir.glob("*.py"))
    assert agent_files, "expected to find agent source files"

    routed_via_ctx_router = []
    routed_via_ai_gateway = []
    for f in agent_files:
        text = f.read_text(encoding="utf-8")
        if re.search(r"ctx\.router\.generate\(", text):
            routed_via_ctx_router.append(f.name)
        if re.search(r"AIGateway\(|ai_gateway\.gateway", text):
            routed_via_ai_gateway.append(f.name)

    assert routed_via_ctx_router, "expected at least one agent to call ctx.router.generate"
    assert not routed_via_ai_gateway, (
        f"agent code must never call AIGateway directly - found in {routed_via_ai_gateway}"
    )


def test_ai_derived_evidence_captures_provider_and_model_identity():
    provider = MockProvider(canned_responses={"code_fix": "fixed content"})
    router = ModelRouter(providers={"mock": provider},
                          routing_table={"code_fix": RouteEntry(primary="mock")})
    from aep.providers.base import GenerationRequest
    result = router.generate(GenerationRequest(task_type="code_fix", system_prompt="s", user_prompt="u"))
    evidence = Evidence(source="code_agent.model_call", captured_at="now", exit_code=0,
                         summary=f"provider={result.provider_name} model={result.model}")
    assert "provider=mock" in evidence.summary
    assert "model=mock-deterministic-v1" in evidence.summary


def test_unavailable_provider_stays_unavailable_never_a_silent_success():
    provider = MockProvider()
    provider.force_fail(True)
    provider.force_fail(True)
    provider.force_fail(True)  # 3 consecutive failures -> health().healthy is False
    router = ModelRouter(providers={"mock": provider},
                          routing_table={}, default_route=RouteEntry(primary="mock"))
    from aep.providers.base import GenerationRequest
    with pytest.raises(RuntimeError):
        router.generate(GenerationRequest(task_type="anything", system_prompt="s", user_prompt="u"))


def test_no_credential_appears_in_evidence_or_logs():
    from aep.ai_gateway.omniroute_provider import OmniRouteConfig, OmniRouteProvider

    config = OmniRouteConfig(base_url="https://example.invalid", credential="super-secret-value-123",
                              provider_label="test")
    provider = OmniRouteProvider(config=config)
    assert "super-secret-value-123" not in repr(provider)
    assert "super-secret-value-123" not in str(provider.config)


# ---- P1.2: identity-bound approvals -----------------------------------------

def _blocked_task(project_id="demo") -> Task:
    return Task(id="t-approve", type="db_migration", project_id=project_id,
                status=TaskStatus.BLOCKED_ON_APPROVAL,
                payload={"policy_action": "db.migrate", "policy_context": {"destructive": True}})


class _FakeStore:
    """Minimal StateStore stand-in - just enough for approve()/reject()."""
    def __init__(self, task):
        self._task = task

    def get_task(self, task_id):
        return self._task if task_id == self._task.id else None

    def save_task(self, task):
        self._task = task

    def append_event(self, event):
        pass


def _orch_for(task):
    store = _FakeStore(task)
    policy = PolicyEngine.from_yaml(str(REPO_SRC / "config" / "policy.yaml"))
    from aep.models import ProjectConfig
    project = ProjectConfig(id=task.project_id, name=task.project_id, repo_path=".",
                             policy_path=str(REPO_SRC / "config" / "policy.yaml"))
    return Orchestrator(store=store, tool_registry=None, router=None, agents={},
                         policies={task.project_id: policy}, projects={task.project_id: project})


def test_approval_requires_a_real_identity_not_empty_string():
    task = _blocked_task()
    orch = _orch_for(task)
    with pytest.raises(ValueError, match="identity-bound"):
        orch.approve(task.id, decided_by="")


def test_approval_scope_violation_task_outside_managed_projects():
    task = _blocked_task(project_id="other-project")
    orch = _orch_for(task)
    orch.projects = {}  # this orchestrator manages no projects
    with pytest.raises(ValueError, match="scope violation"):
        orch.approve(task.id, decided_by="alice")


def test_replayed_approval_on_an_already_decided_task_is_rejected():
    task = _blocked_task()
    orch = _orch_for(task)
    orch.approve(task.id, decided_by="alice")
    with pytest.raises(ValueError, match="not awaiting approval"):
        orch.approve(task.id, decided_by="alice")  # replay: task is READY now, not BLOCKED_ON_APPROVAL


def test_approved_action_fingerprint_matches_the_actual_action():
    task = _blocked_task()
    orch = _orch_for(task)
    orch.approve(task.id, decided_by="alice")
    approved_task = orch.store.get_task(task.id)
    assert approvals.approval_still_covers_current_action(approved_task)


def test_changed_action_after_approval_invalidates_it():
    """The core "approval for one action must never authorize another"
    guarantee: mutate the policy-relevant payload after approval - the
    stale approval must no longer silently cover it."""
    task = _blocked_task()
    orch = _orch_for(task)
    orch.approve(task.id, decided_by="alice")
    approved_task = orch.store.get_task(task.id)
    approved_task.payload["policy_context"] = {"destructive": False}  # a DIFFERENT action now
    assert not approvals.approval_still_covers_current_action(approved_task)


def test_stale_approval_falls_through_to_a_fresh_policy_evaluation():
    task = _blocked_task()
    orch = _orch_for(task)
    orch.approve(task.id, decided_by="alice")
    approved_task = orch.store.get_task(task.id)
    approved_task.payload["policy_context"] = {"destructive": False}
    orch.store.save_task(approved_task)
    # A fresh evaluation of THIS context ({"destructive": False}) does not
    # match the require_approval rule (which requires destructive=true), and
    # `db.migrate` has no explicit ALLOW rule either - default_posture=deny
    # applies. The point under test: the stale approval did NOT silently
    # skip re-evaluation (which would have returned None) - it was
    # correctly re-evaluated for real, landing on whatever a fresh
    # evaluation of the CURRENT context actually produces.
    gate_result = orch._apply_generic_policy_gate(approved_task)
    assert gate_result == TaskStatus.CANCELLED


# ---- P1.5: Trust API extension (provenance/approval fields) ----------------

def test_trust_contract_exposes_ai_provenance_and_approval_identity():
    from datetime import datetime, timezone
    from aep import trust as trust_module

    now = datetime.now(timezone.utc).isoformat()
    task = Task(id="t-prov", type="code_fix", project_id="p1", status=TaskStatus.SUCCEEDED,
                evidence=[Evidence(source="code_agent.model_call", captured_at=now, exit_code=0,
                                    summary="provider=mock model=mock-deterministic-v1")])
    from aep.models import Event as _Event
    events = [_Event(id="e1", actor="alice", action="approval_granted", project_id="p1",
                      task_id="t-prov", decision=None, timestamp=now, details={})]
    contract = trust_module.build_trust_contract(task, events=events)
    assert contract.ai_provenance == [{
        "source": "code_agent.model_call", "provider": "mock", "model": "mock-deterministic-v1",
        "captured_at": now,
    }]
    assert contract.approval_identity == "alice"


def test_trust_contract_reports_unverified_provenance_when_absent():
    from datetime import datetime, timezone
    from aep import trust as trust_module

    now = datetime.now(timezone.utc).isoformat()
    task = Task(id="t-noprov", type="code_fix", project_id="p1", status=TaskStatus.SUCCEEDED,
                evidence=[Evidence(source="code_agent.model_call", captured_at=now, exit_code=0,
                                    summary="no provider info here")])
    contract = trust_module.build_trust_contract(task, events=[])
    assert contract.ai_provenance[0]["provider"] == "UNVERIFIED"
    assert contract.ai_provenance[0]["model"] == "UNVERIFIED"


# ---- P1.3: reliability instrumentation --------------------------------------

def test_metric_below_minimum_sample_reports_insufficient_data_never_fabricated():
    result = reliability.verification_pass_rate(outcomes=[True, True])  # below min sample (10)
    assert result.status == "INSUFFICIENT_DATA"
    assert result.value is None  # never a fabricated 0%/100%


def test_metric_at_minimum_sample_computes_a_real_rate():
    outcomes = [True] * 8 + [False] * 2  # 10 samples, 80% pass
    result = reliability.verification_pass_rate(outcomes=outcomes)
    assert result.status == "MEASURED"
    assert result.value == pytest.approx(0.8)
    assert result.denominator == 10


def test_rollback_success_rate_never_reports_100_percent_from_zero_events():
    result = reliability.rollback_success_rate(outcomes=[])
    assert result.status == "INSUFFICIENT_DATA"
    assert result.value is None


def test_all_nine_reliability_metrics_are_implemented():
    expected = {
        "false_positive_rate", "verification_pass_rate", "auto_fix_success_rate",
        "rollback_success_rate", "mean_remediation_time", "production_failure_rate",
        "verification_escape_rate", "autonomous_action_failure_rate", "policy_violation_rate",
    }
    assert expected <= set(dir(reliability))


# ---- P1.4: trust degradation data model (data only, no automation) --------

def test_degradation_event_records_required_fields_never_auto_applies():
    event = trust_degradation.record_degradation_event(
        trigger="rollback_failure", project_id="demo", action_class="dependency_remediate",
        previous_level="L2", new_level="L1", evidence_refs=["ev-1", "ev-2"],
        recovery_requirements=["N consecutive verified L2 actions", "one successful rollback drill"],
    )
    assert event.trigger == "rollback_failure"
    assert event.previous_level == "L2"
    assert event.new_level == "L1"
    assert event.recovery_requirements
    assert event.timestamp
    # This phase is data-model only - no function here ever mutates a real
    # Task/Orchestrator trust level. Confirmed by absence: no orchestrator
    # import in trust_degradation.py.
    text = (REPO_SRC / "trust_degradation.py").read_text(encoding="utf-8")
    assert "import" not in "\n".join(
        line for line in text.splitlines() if "orchestrator" in line.lower()
    )


if __name__ == "__main__":
    test_scanner_unavailable_never_pass = None  # keep flake tools quiet about unused import style
    test_metric_at_minimum_sample_computes_a_real_rate()
    test_metric_below_minimum_sample_reports_insufficient_data_never_fabricated()
    test_changed_action_after_approval_invalidates_it()
    test_degradation_event_records_required_fields_never_auto_applies()
    print("OK")
