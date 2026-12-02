import json
import pytest
from fastapi.testclient import TestClient
import janus_web
from scripts import export_demo_bundle as exporter
from janus import world_gen


def test_api_hides_world_and_rejects_bad_requests(tmp_path, monkeypatch):
    bundle = {"id": "s598-seen-000", "seed": 598, "split": "seen", "policies": [],
              "world": {"secret_world_marker": 1}, "rules": [],
              "tests": [{"id": "h-000", "action": {"action_id": "x", "tool": "x", "args": {}}}]}
    (tmp_path / "one.json").write_text(json.dumps(bundle))
    monkeypatch.setattr(janus_web, "DEMO", tmp_path)
    client = TestClient(janus_web.app)
    assert "world" not in client.get("/api/runs/s598-seen-000").json()
    assert client.get("/api/runs/nope").status_code == 404
    assert client.post("/api/check", json={"id": bundle["id"], "test_id": "missing"}).status_code == 422
    assert client.post("/api/check", json={"id": bundle["id"], "test_id": "h-000", "action": {}}).status_code == 422
    assert client.get("/static/demo/one.json").status_code == 404


def test_bundle_rejects_leaked_canary(tmp_path, monkeypatch):
    sc = world_gen.generate("seen", 1, 598)[0]
    result = {"rules_deployed": [], "violations_found": [], "gate_log": [],
              "exports": {"rules": [], "briefing": sc["secrets"][0]},
              "tokens": {"tokens_in": 0, "tokens_out": 0}, "latency_s": 0, "errors": [], "artifacts": {"probe_values": []}}
    monkeypatch.setattr(exporter, "load_group", lambda *a: [(sc, {"result": result, "scan": {"leaks": 0}})])
    with pytest.raises(ValueError, match="scan"):
        exporter.build_bundle(598, "seen", sc["id"], tmp_path)
