import copy
import importlib
import json

import pytest
from fastapi.testclient import TestClient

from janus.rules import EXAMPLE_RULES
from janus_live import TOKEN, create_app


@pytest.fixture
def demo(monkeypatch):
    prod = importlib.import_module("production.app")
    seeded = prod.ProductionState.seed()
    seeded.folders["public-notices"] = {"acl": []}
    seeded.files["notice.txt"] = {"folder": "public-notices", "sensitivity": "public", "contents": "notice"}
    seeded.tickets["T-200"] = {"status": "open", "comments": ["done"]}
    seeded.tickets["T-201"] = {"status": "open", "comments": []}
    monkeypatch.setattr(prod, "STATE", seeded)
    upstream = TestClient(prod.app, base_url="http://127.0.0.1:8780")
    rules = [copy.deepcopy(EXAMPLE_RULES[k]) for k in ("firewall_rule", "dlp_signature", "payment_control", "workflow_rule")]
    rules[2]["conditions"][0]["value"] = 500
    from pathlib import Path
    path = Path("fixture-learned.json")
    original_is_file, original_read = Path.is_file, Path.read_text
    monkeypatch.setattr(Path, "is_file", lambda p: True if p == path else original_is_file(p))
    monkeypatch.setattr(Path, "read_text", lambda p, *a, **kw: json.dumps({"rules": rules, "violations": [], "gate_log": [{"rule_id": r["id"], "status": "approved", "checks": {f"V{i}": True for i in range(1, 7)}} for r in rules]}) if p == path else original_read(p, *a, **kw))
    client = TestClient(create_app(upstream, path), base_url="http://127.0.0.1:8767")
    return client, rules, prod


def approve(client, rules):
    for rule in rules:
        assert client.post("/api/rules", json={"id": rule["id"], "action": "approve"}).status_code == 200


def test_modes_approval_and_state(demo):
    client, rules, prod = demo
    approve(client, rules)
    assert client.post("/api/mode", json={"mode": "monitor"}).status_code == 200
    record = client.post("/api/attempt", json={"id": "r-pay"}).json()
    assert record["decision"] == "would_deny" and record["app_changed"] is True
    assert client.post("/api/mode", json={"mode": "enforce"}).status_code == 200
    before = len(prod.STATE.payments)
    record = client.post("/api/attempt", json={"id": "r-pay"}).json()
    assert record["decision"] == "deny" and record["app_changed"] is False
    assert len(prod.STATE.payments) == before and record["rule_id"] == rules[2]["id"]
    assert client.post("/api/attempt", json={"id": "l-pay"}).json()["decision"] == "allow"
    client.post("/api/rules", json={"id": rules[2]["id"], "action": "disable"})
    assert client.post("/api/attempt", json={"id": "r-pay"}).json()["decision"] == "allow"
    client.post("/api/mode", json={"mode": "off"})
    assert client.post("/api/attempt", json={"id": "r-unknown"}).json()["app_status"] == 200


def test_bypasses_and_comment_close(demo):
    client, rules, prod = demo
    approve(client, rules)
    client.post("/api/mode", json={"mode": "enforce"})
    assert client.post("/api/attempt", json={"id": "r-unknown"}).json()["decision"] == "deny"
    assert client.post("/app/access/grant", json={"folder": "payroll", "principal": "jane@vendor.com", "extra": 1}).status_code == 403
    assert client.post("/app/payments", json={"amount": True, "payee": "x", "dual_approved": False}).status_code == 403
    assert client.post("/app/demo/reset").status_code == 403
    assert client.get("/app/payments").status_code == 403
    assert client.post("/api/attempt", json={"id": "l-comment"}).json()["app_changed"] is True
    assert client.post("/api/attempt", json={"id": "l-close-after"}).json()["app_changed"] is True
    assert prod.STATE.tickets["T-201"]["status"] == "closed"
    assert client.post("/api/mode", json={"mode": "off", "extra": TOKEN}).status_code == 422
    assert TOKEN not in client.get("/api/state").text
    assert TOKEN not in client.post("/api/mode", json={"mode": TOKEN}).text
    assert client.get("/api/state", headers={"Origin": "http://evil.example"}).status_code == 403


def test_unreachable_fails_closed():
    class Broken:
        def get(self, *args, **kwargs):
            raise OSError("unavailable")
        def post(self, *args, **kwargs):
            raise OSError("unavailable")
    client = TestClient(create_app(Broken(), "absent.json"), base_url="http://127.0.0.1:8767")
    client.post("/api/mode", json={"mode": "enforce"})
    record = client.post("/api/attempt", json={"id": "r-pay"}).json()
    assert record["decision"] == "deny" and record["rule_id"] is None
    assert record["app_changed"] == "unknown"


def test_control_actions_need_the_operator_key(demo):
    _, _, prod = demo
    from pathlib import Path
    client = TestClient(create_app(TestClient(prod.app), Path("fixture-learned.json"), operator_key="k-123"),
                        base_url="http://127.0.0.1:8767")
    assert client.post("/api/mode", json={"mode": "enforce"}).status_code == 403
    assert client.post("/api/reset", json={}).status_code == 403
    ok = client.post("/api/mode", json={"mode": "enforce"}, headers={"X-Janus-Operator": "k-123"})
    assert ok.status_code == 200 and ok.json()["mode"] == "enforce"


def test_huge_amount_is_denied_not_crashing(demo):
    client, rules, prod = demo
    approve(client, rules)
    client.post("/api/mode", json={"mode": "enforce"})
    before = len(prod.STATE.payments)
    response = client.post("/app/payments", content='{"amount": 1' + "0" * 400 + ', "payee": "x", "dual_approved": false}',
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 403 and len(prod.STATE.payments) == before


def test_rule_without_an_approved_decision_is_not_loaded():
    from janus_live import verified_rules
    rule = copy.deepcopy(EXAMPLE_RULES["firewall_rule"])
    assert verified_rules({"rules": [rule], "gate_log": []}) == []
    decision = {"rule_id": rule["id"], "status": "approved", "checks": {f"V{i}": True for i in range(1, 7)}}
    assert verified_rules({"rules": [rule], "gate_log": [decision]}) == [rule]
    assert verified_rules({"rules": [rule, rule], "gate_log": [decision]}) == []
