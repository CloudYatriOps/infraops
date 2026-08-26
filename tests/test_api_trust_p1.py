"""API surface for Trust P1: `GET /projects/<id>/reliability`. Same
real-Postgres-integration convention as test_api_scan_lifecycle.py.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.db_pg_helper import local_postgres_available

pytestmark = pytest.mark.skipif(not local_postgres_available(),
                                 reason="local Postgres not reachable")

FIXTURE_REPO = str(Path(__file__).resolve().parent / "fixtures" / "infra" / "terraform")


@pytest.fixture()
def dev_client(monkeypatch):
    monkeypatch.setenv("AEP_API_DEV_MODE", "1")
    from aep.api.app import create_app
    app = create_app()
    return app, app.test_client()


def test_reliability_endpoint_reports_insufficient_data_for_a_fresh_project(dev_client):
    _app, client = dev_client
    resp = client.post("/projects", json={"name": "reliability-fresh", "repo_path": FIXTURE_REPO})
    project_id = resp.get_json()["id"]

    resp = client.get(f"/projects/{project_id}/reliability")
    assert resp.status_code == 200
    metrics = resp.get_json()["metrics"]
    assert set(metrics) == {
        "verification_pass_rate", "auto_fix_success_rate", "policy_violation_rate",
        "false_positive_rate", "rollback_success_rate", "production_failure_rate",
        "verification_escape_rate", "autonomous_action_failure_rate", "mean_remediation_time",
    }
    for name, metric in metrics.items():
        assert metric["status"] == "INSUFFICIENT_DATA", f"{name} should be insufficient on a fresh project"
        assert metric["value"] is None, f"{name} must never fabricate a value with zero real data"


def test_reliability_endpoint_404s_for_unknown_project(dev_client):
    _app, client = dev_client
    resp = client.get("/projects/ffffffff-ffff-ffff-ffff-ffffffffffff/reliability")
    assert resp.status_code == 404


def test_task_trust_endpoint_still_works_and_carries_new_p1_fields(dev_client):
    _app, client = dev_client
    resp = client.post("/projects", json={"name": "trust-p1-fields", "repo_path": FIXTURE_REPO})
    project_id = resp.get_json()["id"]
    resp = client.post(f"/projects/{project_id}/scan")
    assert resp.status_code == 201, resp.get_json()
    scan_id = resp.get_json()["task_id"]

    resp = client.get(f"/tasks/{scan_id}/trust")
    assert resp.status_code == 200
    contract = resp.get_json()
    assert "ai_provenance" in contract
    assert "approval_identity" in contract
    assert contract["ai_provenance"] == []  # a scan makes no AI calls
    assert contract["approval_identity"] is None  # a scan is never approved/rejected
