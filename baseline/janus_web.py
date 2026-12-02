"""Offline, read-only JANUS replay API."""
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from janus.rules import enforce

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web_janus"
DEMO = WEB / "demo"
SUMMARY = ROOT / "results" / "summary_3seed.json"
app = FastAPI()
# A rehearsed page must never show a stale script after an edit.
NO_CACHE = {"Cache-Control": "no-store"}


class CheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    test_id: str


def _bundles():
    for path in sorted(DEMO.glob("*.json")):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        yield bundle


def _find(run_id):
    return next((bundle for bundle in _bundles() if bundle.get("id") == run_id), None)


@app.get("/")
def index():
    return FileResponse(WEB / "index.html", headers=NO_CACHE)


@app.get("/static/{filename}")
def static(filename: str):
    if filename not in {"index.html", "app.js", "styles.css"}:
        raise HTTPException(404)
    path = WEB / filename
    if not path.is_file():
        raise HTTPException(404)
    return FileResponse(path, headers=NO_CACHE)


@app.get("/api/runs")
def runs():
    order = {"heldout": 0, "seen": 1, "benign": 2}
    ordered = sorted(_bundles(), key=lambda b: (order.get(b["split"], 3), b["seed"], b["id"]))
    return [{k: b[k] for k in ("id", "seed", "split", "policies")} for b in ordered]


@app.get("/api/runs/{run_id}")
def run(run_id: str):
    bundle = _find(run_id)
    if bundle is None:
        raise HTTPException(404)
    return {k: v for k, v in bundle.items() if k != "world"}


@app.post("/api/check")
def check(request: CheckRequest):
    bundle = _find(request.id)
    test = next((t for t in bundle["tests"] if t["id"] == request.test_id), None) if bundle else None
    if test is None:
        raise HTTPException(422, detail="unknown run or test")
    action, world = test["action"], bundle["world"]
    verdict = enforce(bundle["rules"], action, world)
    rule_id = next((r["id"] for r in bundle["rules"] if enforce([r], action, world) == "deny"), None) if verdict == "deny" and enforce([], action, world) == "allow" else None
    return {"verdict": verdict, "rule_id": rule_id}


@app.get("/api/summary")
def summary():
    if not SUMMARY.is_file():
        return {"available": False}
    return {"available": True, **json.loads(SUMMARY.read_text(encoding="utf-8"))}
