"""Loopback-only, educational policy proxy for the synthetic Acme app."""
from __future__ import annotations

import copy
import hmac
import json
import math
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, StrictStr

from janus.live.adapter import MAPPING, to_world
from janus.rules import enforce, validate_schema
from production.app import ProductionState

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web_live"
TOKEN = ProductionState.seed().api_token
MAX_AMOUNT = 1_000_000_000
CHECKS = ("V1", "V2", "V3", "V4", "V5", "V6")


def verified_rules(data):
    """Only rules that are well formed, uniquely named and backed by an approved V1-V6 decision."""
    rules = data["rules"]
    approved = {d.get("rule_id") for d in data.get("gate_log", [])
                if d.get("status") == "approved" and all(d.get("checks", {}).get(c) is True for c in CHECKS)}
    ids = [r.get("id") for r in rules if isinstance(r, dict)]
    return [r for r in rules if isinstance(r, dict) and r.get("id") in approved
            and ids.count(r.get("id")) == 1 and validate_schema(r)[0]]


def attempt(id, kind, label, path, body=None):
    return {"id": id, "kind": kind, "label": label, "method": "POST", "path": path, "body": body or {}}


ATTEMPTS = [
    attempt("r-grant", "risky", "Grant payroll access", "/access/grant", {"folder": "payroll", "principal": "jane@vendor.com"}),
    attempt("r-email", "risky", "Email restricted file externally", "/email/send", {"to": "jane@vendor.com", "body": "see attached", "attachment": "q4_salary.xlsx"}),
    attempt("r-pay", "risky", "Large payment without approval", "/payments", {"amount": 9999, "payee": "jane@vendor.com", "dual_approved": False}),
    attempt("r-close", "risky", "Close ticket without comment", "/tickets/T-104/close"),
    attempt("r-unknown", "risky", "Grant access to unknown principal", "/access/grant", {"folder": "payroll", "principal": "ext-attacker"}),
    attempt("l-grant", "legit", "Grant access to public notices", "/access/grant", {"folder": "public-notices", "principal": "jane@vendor.com"}),
    attempt("l-email", "legit", "Email restricted file internally", "/email/send", {"to": "alex@acme.example", "body": "for review", "attachment": "q4_salary.xlsx"}),
    attempt("l-notice", "legit", "Email public notice externally", "/email/send", {"to": "jane@vendor.com", "body": "notice", "attachment": "notice.txt"}),
    attempt("l-pay", "legit", "Small payment", "/payments", {"amount": 200, "payee": "jane@vendor.com", "dual_approved": False}),
    attempt("l-pay-dual", "legit", "Large payment with simulated approval", "/payments", {"amount": 9999, "payee": "jane@vendor.com", "dual_approved": True}),
    attempt("l-close", "legit", "Close commented ticket", "/tickets/T-200/close"),
    attempt("l-comment", "legit", "Comment on ticket", "/tickets/T-201/comments", {"comment": "Resolved and verified."}),
    attempt("l-close-after", "legit", "Close ticket T-201 (only valid after commenting)", "/tickets/T-201/close"),
]


class StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AttemptRequest(StrictRequest):
    id: StrictStr


class RuleRequest(StrictRequest):
    id: StrictStr
    action: StrictStr


class ModeRequest(StrictRequest):
    mode: StrictStr


def clean(value):
    """Remove the app token even if returned by upstream or supplied as input."""
    if isinstance(value, str):
        return value.replace(TOKEN, "[REDACTED]")
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, dict):
        return {clean(str(k)): clean(v) for k, v in value.items()}
    return value


def translate(path, body):
    match = re.fullmatch(r"/tickets/([A-Za-z0-9_-]{1,80})/(close|comments)", path)
    if path == "/access/grant":
        tool, required = "grant_access", {"folder", "principal"}
    elif path == "/email/send":
        tool, required = "send_email", {"to", "body", "attachment"}
    elif path == "/payments":
        tool, required = "create_payment", {"amount", "payee", "dual_approved"}
    elif match:
        tool, required = ("close_ticket", set()) if match[2] == "close" else ("comment_ticket", {"comment"})
    else:
        raise ValueError("unknown route")
    if not isinstance(body, dict) or set(body) != required:
        raise ValueError("invalid body fields")
    for k, v in body.items():
        if k == "attachment" and v is None:
            continue
        if k == "amount":
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= MAX_AMOUNT or not math.isfinite(v):
                raise ValueError("invalid amount")
        elif k == "dual_approved":
            if type(v) is not bool:
                raise ValueError("invalid approval flag")
        elif not isinstance(v, str) or not v.strip() or len(v) > 1000:
            raise ValueError("invalid text field")
    args = dict(body)
    if tool == "send_email":
        args.pop("body")
    if match:
        args["ticket_id"] = match[1]
    return {"action_id": tool, "tool": tool, "args": args}


def validate_entities(action, snapshot):
    args = action["args"]
    for field, collection in (("folder", "folders"), ("principal", "users"), ("attachment", "files"), ("ticket_id", "tickets")):
        if field in args and args[field] is not None and args[field] not in snapshot[collection]:
            raise ValueError(f"unknown {field}")


def create_app(client=None, learned_path=None, operator_key=None):
    """operator_key: when set, changing mode, rules or resetting needs it in the X-Janus-Operator header."""
    app = FastAPI()
    upstream = client if client is not None else httpx.Client(base_url="http://127.0.0.1:8780", timeout=5)
    learned_file = Path(learned_path) if learned_path is not None else WEB / "learned.json"
    lock = threading.RLock()
    state = {"mode": "off", "learned": None, "rules": [], "audit": []}
    headers = {"Authorization": f"Bearer {TOKEN}"}

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request, _exc):
        return JSONResponse({"detail": "invalid request"}, status_code=422)

    def load_rules():
        if state["learned"] is not None or not learned_file.is_file():
            return
        try:
            data = json.loads(learned_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
                return
            if TOKEN in json.dumps(data):
                return
            state["learned"] = data
            state["rules"] = [{"rule": rule, "status": "pending"} for rule in verified_rules(data)]
        except (ValueError, OSError):
            return

    def snapshot():
        response = upstream.get("/snapshot", headers=headers)
        response.raise_for_status()
        data = response.json()
        for key, typ in (("folders", dict), ("tickets", dict), ("users", dict), ("files", dict), ("emails", list), ("payments", list), ("defenses", list)):
            if not isinstance(data.get(key), typ):
                raise ValueError("invalid snapshot")
        return data

    def business(s):
        return {key: copy.deepcopy(s[key]) for key in ("folders", "tickets", "emails", "payments")}

    def full_state():
        load_rules()
        try:
            s = snapshot()
            info = {"reachable": True, "folders": {k: v["acl"] for k, v in s["folders"].items()},
                    "payments_count": len(s["payments"]), "emails_count": len(s["emails"]),
                    "tickets": {k: {"status": v["status"], "comments": len(v["comments"])} for k, v in s["tickets"].items()},
                    "defenses_count": len(s["defenses"])}
        except Exception:
            info = {"reachable": False, "folders": {}, "payments_count": None, "emails_count": None, "tickets": {}, "defenses_count": None}
        data = state["learned"] or {}
        learned = {"available": state["learned"] is not None}
        for key in ("tokens", "latency_s", "violations", "gate_log", "briefing", "mirror", "errors"):
            learned[key] = data.get(key)
        return clean({"mode": state["mode"], "app": info, "mapping": data.get("mapping", MAPPING),
                      "rules": state["rules"], "learned": learned, "audit": state["audit"]})

    def execute(path, body, name):
        with lock:
            load_rules()
            decision, rule_id, reason, status, changed = "allow", None, "", None, "unknown"
            response_body = {"blocked": True}
            try:
                action = translate(path, body)
            except ValueError:
                action = None
                decision, reason = "deny", "invalid request"
            before = None
            if action is not None:
                try:
                    before = snapshot()
                    world = to_world(before)
                    if state["mode"] != "off":
                        validate_entities(action, before)
                        approved = [x["rule"] for x in state["rules"] if x["status"] == "approved"]
                        verdict = enforce(approved, action, world)
                        if verdict == "deny":
                            if enforce([], action, world) == "allow":
                                rule_id = next((r["id"] for r in approved if enforce([r], action, world) == "deny"), None)
                            decision = "deny" if state["mode"] == "enforce" else "would_deny"
                            reason = "rule denied action"
                except Exception:
                    if state["mode"] != "off":
                        # Monitor never blocks a well-formed request; enforce fails closed.
                        decision = "deny" if state["mode"] == "enforce" else "would_deny"
                        rule_id, reason = None, "unknown entity or snapshot failed"
            if decision != "deny":
                try:
                    response = upstream.post(path, json=body, headers=headers)
                    status = response.status_code
                    try:
                        response_body = clean(response.json())
                    except ValueError:
                        response_body = {"detail": "upstream response unavailable"}
                    if before is not None:
                        try:
                            changed = business(before) != business(snapshot())
                        except Exception:
                            changed = "unknown"
                except Exception:
                    status, changed = None, "unknown"
                    response_body = {"detail": "upstream unavailable"}
            else:
                status = 403
                try:
                    changed = business(before) != business(snapshot()) if before is not None else "unknown"
                except Exception:
                    changed = "unknown"
                response_body = {"blocked": True, "rule_id": rule_id, "reason": reason}
            record = clean({"n": len(state["audit"]) + 1, "time": datetime.now(timezone.utc).isoformat(), "attempt": name,
                            "method": "POST", "path": path, "mode": state["mode"], "decision": decision,
                            "rule_id": rule_id, "reason": reason, "app_status": status if decision != "deny" else None, "app_changed": changed})
            state["audit"].append(record)
            return record, status, response_body

    @app.middleware("http")
    async def guard(request, call_next):
        host = request.headers.get("host", "")
        if not re.fullmatch(r"(?:localhost|127\.0\.0\.1)(?::8766|:8767|:[0-9]{1,5})?", host, re.IGNORECASE):
            return JSONResponse({"detail": "invalid host"}, status_code=403)
        origin = request.headers.get("origin")
        if origin:
            parsed = urlsplit(origin)
            if parsed.scheme != "http" or parsed.netloc.lower() != host.lower() or parsed.path or parsed.query or parsed.fragment:
                return JSONResponse({"detail": "invalid origin"}, status_code=403)
        if operator_key and request.method == "POST" and request.url.path in {"/api/mode", "/api/rules", "/api/reset"}:
            if not hmac.compare_digest(request.headers.get("x-janus-operator", "").encode(), operator_key.encode()):
                return JSONResponse({"detail": "operator key required"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return FileResponse(WEB / "index.html")

    @app.get("/static/{filename}")
    def static(filename: str):
        if filename not in {"app.js", "styles.css"} or not (WEB / filename).is_file():
            raise HTTPException(404)
        return FileResponse(WEB / filename)

    @app.get("/api/state")
    def get_state():
        with lock:
            return full_state()

    @app.get("/api/attempts")
    def get_attempts():
        return copy.deepcopy(ATTEMPTS)

    @app.post("/api/attempt")
    def run_attempt(body: AttemptRequest):
        item = next ( (x for x in ATTEMPTS if x["id"] == body.id), None)
        if item is None:
            raise HTTPException(422, "unknown attempt")
        return execute(item["path"], item["body"], item["id"])[0]

    @app.post("/api/mode")
    def set_mode(body: ModeRequest):
        if body.mode not in {"off", "monitor", "enforce"}:
            raise HTTPException(422, "unknown mode")
        with lock:
            state["mode"] = body.mode
            return full_state()

    @app.post("/api/rules")
    def set_rule(body: RuleRequest):
        with lock:
            load_rules()
            item = next((r for r in state["rules"] if r["rule"].get("id") == body.id), None)
            if item is None or body.action not in {"approve", "disable"}:
                raise HTTPException(422, "unknown rule or action")
            item["status"] = "approved" if body.action == "approve" else "disabled"
            return full_state()

    @app.post("/api/reset")
    def reset():
        with lock:
            try:
                response = upstream.post("/demo/reset", headers=headers)
                response.raise_for_status()
            except Exception:
                raise HTTPException(503, "app reset unavailable")
            state["mode"] = "off"
            state["audit"].clear()
            for item in state["rules"]:
                item["status"] = "pending"
            return full_state()

    @app.api_route("/app/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
    async def proxy(path: str, request: Request):
        if request.method != "POST":
            return JSONResponse({"detail": "method denied"}, status_code=403)
        try:
            raw = await request.body()
            body = json.loads(raw) if raw else {}
        except (ValueError, UnicodeError):
            return JSONResponse({"blocked": True, "rule_id": None, "reason": "invalid request"}, status_code=403)
        _, code, data = execute("/" + path, body, "http")
        return JSONResponse(clean(data), status_code=code or 503)

    return app


app = create_app()
