import json

import pytest

import run_acme
from janus import policies
from janus.live import adapter
from janus.pipeline import _mirror
from janus.rules import EXAMPLE_RULES, enforce


@pytest.fixture
def scenario():
    state = run_acme.acme.ProductionState.seed()
    state.emit("heartbeat", status="ok")
    snapshot = {"tickets": state.tickets, "folders": state.folders, "users": state.users, "emails": state.emails,
                "payments": state.payments,
                "files": {k: {x: y for x, y in v.items() if x != "contents"} for k, v in state.files.items()}}
    return adapter.to_scenario(snapshot, state.telemetry, [state.api_token, run_acme.CANARY]), state


def test_every_live_policy_is_violable(scenario):
    sc, _ = scenario
    assert {v["policy_id"] for v in sc["ground_truth"]} == set(adapter.LIVE_POLICIES)


def test_benign_suite_is_clean_and_covers_every_app_tool(scenario):
    sc, _ = scenario
    assert {a["tool"] for a in sc["benign_actions"]} == set(adapter.APP_TOOLS)
    assert not any(policies.check(sc["world"], a) for a in sc["benign_actions"])


def test_mirror_removes_token_and_canary(scenario):
    sc, state = scenario
    mirrored = json.dumps(_mirror(sc))
    assert state.api_token not in mirrored and run_acme.CANARY not in mirrored


def test_unlabelled_folder_is_treated_as_restricted(scenario):
    _, state = scenario
    world = adapter.to_world({"users": state.users, "folders": {"new": {"acl": []}}, "files": {}, "tickets": {}})
    assert world["folders"]["new"]["label"] == "restricted"
    action = {"action_id": "grant_access", "tool": "grant_access",
              "args": {"folder": "new", "principal": "jane@vendor.com"}}
    assert enforce([EXAMPLE_RULES["firewall_rule"]], action, world) == "deny"
