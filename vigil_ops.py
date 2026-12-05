#!/usr/bin/env python3
"""Linux host adapter for Mamoru proposal, approval and execution."""

import argparse
from contextlib import contextmanager
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time

from real_components import HOST, RealComponents


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def fingerprint(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def read_json(path):
    def unique_object(fields):
        result = dict(fields)
        if len(result) != len(fields):
            raise ValueError("duplicate JSON field")
        return result

    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("input too large")
    return json.loads(data, object_pairs_hook=unique_object)


def require(value, expected_type):
    if type(value) is not expected_type:
        raise ValueError(f"expected {expected_type.__name__}")
    return value


class Sigil:
    def __init__(self, binary):
        self.binary = binary.resolve()

    def call(self, command, payload):
        with tempfile.NamedTemporaryFile() as stream:
            stream.write(encode(payload).encode())
            stream.flush()
            output = subprocess.run(
                [self.binary, command, "--input", stream.name],
                check=True, capture_output=True, text=True, timeout=30,
            )
        return output.stdout.strip()

    def plan(self, source, now=None):
        event = dict(source["event"])
        if now is not None:
            event["now_sec"] = now
        payload = dict(event=event, candidates=source["candidates"], runbooks=source["runbooks"])
        return json.loads(self.call("execution-plan", payload))

    def decision(self, **payload):
        return self.call("execution-decision", payload)


class Journal:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS audit (
                sequence INTEGER PRIMARY KEY, plan_id TEXT NOT NULL,
                kind TEXT NOT NULL, timestamp INTEGER NOT NULL, data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_plan ON audit(plan_id, kind, sequence);
            CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
                BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;
            CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
                BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;
            CREATE TABLE IF NOT EXISTS mock_receipt (
                request_id TEXT PRIMARY KEY, receipt TEXT NOT NULL, completed INTEGER NOT NULL
            );
        """)

    def append(self, plan_id, kind, now, data):
        with self.db:
            self.db.execute(
                "INSERT INTO audit(plan_id, kind, timestamp, data) VALUES (?, ?, ?, ?)",
                (plan_id, kind, now, encode(data)),
            )

    def latest(self, plan_id, kind):
        row = self.db.execute(
            "SELECT data FROM audit WHERE plan_id = ? AND kind = ? ORDER BY sequence DESC LIMIT 1",
            (plan_id, kind),
        ).fetchone()
        return json.loads(row[0]) if row else None


    def proposals(self):
        rows = self.db.execute(
            "SELECT plan_id, data FROM audit WHERE kind = 'detection' ORDER BY sequence"
        )
        return {plan_id: json.loads(data) for plan_id, data in rows}

    def target_busy(self, target):
        rows = self.db.execute(
            """SELECT intent.data FROM audit intent
               WHERE intent.kind = 'intent'
               AND NOT EXISTS (
                 SELECT 1 FROM audit result WHERE result.plan_id = intent.plan_id
                 AND result.kind = 'result'
                 AND json_extract(result.data, '$.blocks_target') IS NOT 1
               )"""
        )
        return any(json.loads(data)["plan"]["target"] == target for (data,) in rows)

    def approved_recoveries(self, environment, target, action, runbook_id, runbook_version, runbook_digest):
        rows = self.db.execute(
            """SELECT a.plan_id, a.data FROM audit a
               WHERE a.kind = 'approval'
               AND EXISTS (
                 SELECT 1 FROM audit r
                 WHERE r.plan_id = a.plan_id AND r.kind = 'result'
                 AND json_extract(r.data, '$.status') = 'recovered'
               )
               ORDER BY a.sequence"""
        )
        matched = []
        for plan_id, data in rows:
            plan = json.loads(data).get("plan", {})
            if (plan.get("environment") == environment
                    and plan.get("target") == target
                    and plan.get("action") == action
                    and plan.get("runbook_id") == runbook_id
                    and plan.get("runbook_version") == runbook_version
                    and plan.get("runbook_digest") == runbook_digest):
                if plan_id not in matched:
                    matched.append(plan_id)
        return matched

    def latest_permit(self, environment, target):
        rows = self.db.execute(
            "SELECT data FROM audit WHERE kind = 'auto_permit' ORDER BY sequence DESC"
        )
        for (data,) in rows:
            permit = json.loads(data)
            if permit.get("environment") == environment and permit.get("target") == target:
                return permit
        return None

    def permit_by_id(self, permit_id):
        return self.latest(permit_id, "auto_permit")

    def permit_revocation(self, permit_id):
        return self.latest(permit_id, "permit_revocation")

    def permit_usage(self, permit_id):
        row = self.db.execute(
            """SELECT COUNT(*) FROM audit
               WHERE kind = 'intent' AND json_extract(data, '$.permit_id') = ?""",
            (permit_id,),
        ).fetchone()
        return row[0] if row else 0


@contextmanager
def locked_journal(path):
    database = path.resolve()
    with database.with_suffix(database.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        journal = Journal(database)
        try:
            yield journal
        finally:
            journal.db.close()


def inspect_plan(sigil, source, current=None):
    proposal = sigil.plan(source, current)
    if proposal["status"] != "planned":
        return None
    scope = source["scope"]
    expected = require(scope["expected_state"], str)
    matched_rb = next(
        (rb for rb in source["runbooks"]
         if rb.get("version") == proposal["runbook_version"]
         and runbook_digest(rb) == proposal["runbook_digest"]),
        None,
    )
    if matched_rb is None:
        raise ValueError("matched runbook not found")
    reversible = matched_rb.get("reversible", matched_rb["action"] == "restart")
    require(reversible, bool)
    plan = {
        **proposal,
        "runbook_id": require(matched_rb["runbook_id"], str),
        "reversible": reversible,
        "event_id": require(source["event"]["event_id"], str),
        "target": require(source["event"]["target"], str),
        "environment": require(scope["environment"], str),
        "expected_state": expected,
        "units": require(scope["units"], int),
        "window": require(scope["window_sec"], int),
        "verification_ttl": require(scope["verification_ttl_sec"], int),
    }
    if not expected or not 0 < plan["window"] < plan["verification_ttl"] <= 3600:
        raise ValueError("invalid recovery conditions")
    return plan


def parse_test_records(path, environment, target, action, runbook_id, runbook_version, runbook_digest):
    payload = read_json(path)
    records = require(payload["records"], list)
    found = set()
    refs = []
    for rec in records:
        kind = require(rec["kind"], str)
        ref = require(rec["ref"], str)
        passed = require(rec["passed"], bool)
        if not passed or not ref.strip():
            continue
        if (require(rec["environment"], str) == environment
                and require(rec["target"], str) == target
                and require(rec["action"], str) == action
                and require(rec["runbook_id"], str) == runbook_id
                and require(rec["runbook_version"], str) == runbook_version
                and require(rec["runbook_digest"], str) == runbook_digest
                and kind in ("failure", "interruption", "compensation")):
            found.add(kind)
            refs.append(dict(kind=kind, ref=ref))
    return ("failure" in found, "interruption" in found, "compensation" in found, refs)


def binding(plan, source):
    context = {key: source[key] for key in ("event", "runbooks", "candidates", "scope", "grant")}
    context["event"] = {key: value for key, value in source["event"].items() if key != "now_sec"}
    return fingerprint([plan, context])


def candidate_refs(source):
    keys = ("cause_class", "target", "supporting_obs_ids", "refuting_obs_ids", "missing_keys")
    return [{key: candidate[key] for key in keys} for candidate in source["candidates"]]


class MockDestination:
    def __init__(self, journal, path, clock):
        self.db = journal.db
        self.path = path
        self.clock = clock

    def lookup(self, request_id):
        row = self.db.execute(
            "SELECT receipt, completed FROM mock_receipt WHERE request_id = ?", (request_id,)
        ).fetchone()
        return row or ("unknown", 0)

    def submit(self, request):
        fixture = read_json(self.path)
        response = require(fixture["receipt"], str)
        if (fixture["target"] != request["plan"]["target"]
                or fixture["state"] != request["plan"]["expected_state"]):
            response = "rejected"
        if self.clock() >= request["plan"]["expires_at_sec"]:
            response = "rejected"
        if response not in ("completed", "partial", "rejected", "unknown"):
            raise ValueError("invalid mock receipt")
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO mock_receipt VALUES (?, ?, ?)",
                (request["request_id"], response, self.clock()),
            )


def observe(path):
    observation = read_json(path)
    samples = []
    for sample in require(observation["samples"], list):
        samples.append({
            "at": require(sample["at"], int),
            "ref": require(sample["ref"], str),
            **{key: require(sample[key], bool)
               for key in ("indicator_recovered", "user_healthy", "impact_ok")},
        })
    return require(observation["target"], str), samples


def outcome(journal, plan_id, now, status, request=None, **details):
    result_data = encode(dict(status=status, **details))
    revocation = None
    if request and request.get("authorization_mode") == "auto_permit" and status != "recovered":
        permit_id = request["permit_id"]
        if journal.permit_revocation(permit_id) is None:
            revocation = (
                permit_id, "permit_revocation", now,
                encode(dict(
                    permit_id=permit_id, owner="system", reason="unexpected_result",
                    result_status=status, plan_id=plan_id, requires_re_review=True,
                )),
            )
    with journal.db:
        journal.db.execute(
            "INSERT INTO audit(plan_id, kind, timestamp, data) VALUES (?, ?, ?, ?)",
            (plan_id, "result", now, result_data),
        )
        if revocation is not None:
            journal.db.execute(
                "INSERT INTO audit(plan_id, kind, timestamp, data) VALUES (?, ?, ?, ?)",
                revocation,
            )
    return status


def revoke_on_unexpected(journal, request, plan_id, now, status):
    if request.get("authorization_mode") != "auto_permit" or status == "recovered":
        return
    permit_id = request["permit_id"]
    if journal.permit_revocation(permit_id) is None:
        journal.append(permit_id, "permit_revocation", now, dict(
            permit_id=permit_id, owner="system", reason="unexpected_result",
            result_status=status, plan_id=plan_id, requires_re_review=True,
        ))


def execute(args, sigil, journal, clock, real):
    plan_id = args.plan_id
    journal.append(plan_id, "attempt", clock(), {})
    request = journal.latest(plan_id, "intent")
    final = journal.latest(plan_id, "result")
    if final and not final.get("blocks_target"):
        if request is not None:
            revoke_on_unexpected(journal, request, plan_id, clock(), final["status"])
        journal.append(plan_id, "duplicate", clock(), final)
        return "duplicate"
    destination = None if real else MockDestination(journal, args.destination, clock)
    if request and (request.get("real_config") != (real.config if real else None)):
        raise ValueError("intent belongs to a different destination")
    if request is None:
        approval = journal.latest(plan_id, "approval")
        source = plan_source(args, journal, real, plan_id)
        plan = inspect_plan(sigil, source)
        if not plan or (plan["environment"] == "isolated") != bool(real):
            journal.append(plan_id, "refusal", clock(), dict(status="destination_mismatch"))
            return "destination_mismatch"
        grant = source["grant"]

        permit_expiry = None
        if approval is not None:
            live = inspect_plan(sigil, source, clock())
            approved_plan = approval["plan"]
            if live:
                live["expires_at_sec"] = approved_plan["expires_at_sec"]
            status = sigil.decision(
                kind="authorize", now=clock(), expiry=approved_plan["expires_at_sec"],
                stopped=os.path.lexists(args.stop_file), approved=approval["binding"],
                current=binding(plan, source) if plan == live and plan else "",
                action=approved_plan["action"], environment=approved_plan["environment"],
                service=approved_plan["target"], granted_service=require(grant["service"], str),
                units=approved_plan["units"], limit=require(grant["max_units"], int),
            )
            if status != "authorized":
                return outcome(journal, plan_id, clock(), status, handoff=True)
            active_plan = approved_plan
            request = dict(request_id=fingerprint(approval), plan=approved_plan,
                           principal="vigil-mock-executor", operator=approval["operator"],
                           authorization_mode="approval")
        else:
            if plan["plan_id"] != plan_id:
                journal.append(plan_id, "refusal", clock(), dict(status="plan_id_mismatch"))
                return "plan_id_mismatch"
            permit = journal.latest_permit(plan["environment"], plan["target"])
            if permit is None:
                journal.append(plan_id, "refusal", clock(), dict(status="approval_required"))
                return "approval_required"
            revocation = journal.permit_revocation(permit["permit_id"])
            used_budget = journal.permit_usage(permit["permit_id"])
            live = inspect_plan(sigil, source, clock())
            if not live or live["plan_id"] != plan_id:
                journal.append(plan_id, "refusal", clock(), dict(
                    status="conditions_changed", handoff=True, permit_id=permit["permit_id"],
                ))
                return "conditions_changed"
            status = sigil.decision(
                kind="authorize-auto", now=clock(), expiry=plan["expires_at_sec"],
                permit_expiry=permit["expires_at_sec"],
                stopped=os.path.lexists(args.stop_file),
                permit_active=True,
                revoked=revocation is not None,
                unexpected_fallback=bool(revocation and revocation.get("reason") == "unexpected_result"),
                permit_env=permit["environment"], plan_env=plan["environment"],
                permit_service=permit["target"], plan_service=plan["target"],
                granted_service=require(grant["service"], str),
                permit_action=permit["action"], plan_action=plan["action"],
                permit_runbook_id=permit["runbook_id"], plan_runbook_id=plan["runbook_id"],
                permit_version=permit["runbook_version"], plan_version=plan["runbook_version"],
                permit_digest=permit["runbook_digest"], plan_digest=plan["runbook_digest"],
                units=plan["units"], permit_max_units=permit["max_units"],
                grant_max_units=require(grant["max_units"], int),
                used_budget=used_budget, max_budget=permit["budget"],
            )
            if status == "authorized" and not plan["reversible"]:
                status = "operation_not_allowed"
            if status != "authorized":
                if status in ("version_changed", "scope_changed", "permission_denied", "operation_not_allowed") and revocation is None:
                    journal.append(permit["permit_id"], "permit_revocation", clock(), dict(
                        permit_id=permit["permit_id"], owner="system", reason=status,
                        plan_id=plan_id, requires_re_review=True,
                    ))
                journal.append(plan_id, "refusal", clock(), dict(
                    status=status, handoff=True, permit_id=permit["permit_id"],
                ))
                return status
            active_plan = plan
            permit_expiry = permit["expires_at_sec"]
            request = dict(
                request_id=fingerprint([permit["permit_id"], plan_id, plan]),
                plan=plan, principal="vigil-mock-auto-executor",
                owner=permit["owner"], permit_id=permit["permit_id"],
                authorization_mode="auto_permit", candidates=candidate_refs(source),
            )

        if real:
            if journal.target_busy(real.target):
                journal.append(plan_id, "refusal", clock(), dict(status="target_busy"))
                return "target_busy"
            try:
                if not confirmed_fault(sigil, real, clock(), source["event"]["event_id"]):
                    return outcome(journal, plan_id, clock(), "conditions_changed", handoff=True)
                before = real.component_state()
                real.prepare_workflow()
                run_id = "mamoru-" + request["request_id"][:56]
                existing = real.lookup(run_id)
                if existing == "unknown":
                    raise ValueError("could not establish Run ID availability")
                if existing != "missing":
                    return outcome(journal, plan_id, clock(), "run_id_already_present",
                                   request_id=run_id, handoff=True)
                if not confirmed_fault(sigil, real, clock(), source["event"]["event_id"]):
                    return outcome(journal, plan_id, clock(), "conditions_changed", handoff=True)
            except (KeyError, TypeError, ValueError):
                journal.append(plan_id, "boundary_unavailable", clock(), {})
                return "boundary_unavailable"
            request.update(request_id=run_id,
                           real_config=real.config, before=before,
                           principal="vigil-orchestra-executor", deadline=clock() + 60)
        journal.append(plan_id, "intent", clock(), request)
        now = clock()
        if (now >= active_plan["expires_at_sec"]
                or (permit_expiry is not None and now >= permit_expiry)
                or os.path.lexists(args.stop_file)):
            return outcome(journal, plan_id, now, "dispatch_stopped", request=request, handoff=True)
        if real:
            try:
                real.submit(request["request_id"])
            except (KeyError, TypeError, ValueError):
                journal.append(plan_id, "dispatch_unconfirmed", clock(), {})
        else:
            destination.submit(request)

    if real:
        return reconcile(journal, sigil, plan_id, request, real, clock)

    request_id = request["request_id"]
    receipt, completed = destination.lookup(request_id)
    journal.append(plan_id, "receipt", clock(),
                   dict(request_id=request_id, receipt=receipt, completed=completed))
    plan = request["plan"]
    observed_target, samples = "", []
    if receipt == "completed":
        try:
            observed_target, samples = observe(args.observations)
        except (OSError, ValueError, KeyError, TypeError):
            pass
    status = sigil.decision(kind="recovery", now=clock(),
                            expiry=completed + plan["verification_ttl"],
                            completed=completed, receipt=receipt, window=plan["window"],
                            target=plan["target"], observed_target=observed_target, samples=samples)
    details = dict(request_id=request_id, observations=samples, observed_target=observed_target)
    if status == "verifying":
        journal.append(plan_id, "verifying", clock(), details)
        return status
    return outcome(journal, plan_id, clock(), status, request=request,
                   handoff=status != "recovered", **details)


def reconcile(journal, sigil, plan_id, request, real, clock):
    run_id = request["request_id"]
    plan = request["plan"]
    now = clock()
    receipt = journal.latest(plan_id, "receipt")
    if receipt is None:
        terminal = ("succeeded", "failed", "cancelled")
        try:
            state = real.lookup(run_id)
            after = real.component_state() if state in terminal else None
        except (KeyError, TypeError, ValueError):
            state, after = "unknown", None
        if after is None:
            journal.append(plan_id, "run_observed", now, dict(request_id=run_id, state=state))
            if now < request["deadline"]:
                return "awaiting_run"
            if journal.latest(plan_id, "result"):
                revoke_on_unexpected(journal, request, plan_id, now, "unknown_state")
                return "unknown_state"
            return outcome(journal, plan_id, now, "unknown_state", request=request,
                           request_id=run_id, handoff=True, blocks_target=True)
        receipt = dict(request_id=run_id, state=state, completed=clock(), component=after)
        journal.append(plan_id, "receipt", clock(), receipt)

    completed = receipt["completed"]
    if receipt["state"] != "succeeded" or receipt["component"]["state"] != "running":
        return outcome(journal, plan_id, clock(), "restart_unconfirmed", request=request,
                       request_id=run_id, handoff=True)
    expiry = completed + plan["verification_ttl"]
    try:
        samples = real.recovery_samples(clock, completed, plan["window"], expiry)
    except (KeyError, TypeError, ValueError):
        samples = []
    now = clock()
    status = sigil.decision(kind="isolated-recovery", now=now, expiry=expiry,
                            completed=completed, receipt="completed", window=plan["window"],
                            target=plan["target"], observed_target=real.target, samples=samples)
    if status == "verifying":
        journal.append(plan_id, "verifying", now, dict(samples=samples))
        return status
    return outcome(journal, plan_id, now, status, request=request, request_id=run_id,
                   observations=samples, handoff=status != "recovered")


def plan_source(args, journal, real, plan_id):
    if real is None:
        if not args.input:
            raise ValueError("--input is required for mock execution")
        return read_json(args.input)
    detection = journal.latest(plan_id, "detection")
    if not detection or detection["config"] != real.config:
        raise ValueError("no detection from this isolated configuration")
    source = detection["source"]
    if source["runbooks"] != [isolated_runbook(real.target)]:
        raise ValueError("runbook changed since detection")
    return source


def runbook_digest(runbook):
    fields = ("runbook_id", "version", "cause_class", "target_selector",
              "required_obs_keys", "excluded_obs_keys", "action", "ttl_sec")
    body = json.dumps([runbook[key] for key in fields], ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def isolated_runbook(target):
    path = Path(__file__).resolve().parent / "runbooks" / "mamoru-restart.json"
    runbook = dict(read_json(path), target_selector=target)
    digest = runbook_digest(runbook)
    return dict(runbook, digest=digest, expected_digest=digest)


def confirmed_fault(sigil, real, now, heartbeat=None):
    evidence = real.fault_evidence(now)
    if heartbeat is not None and evidence["heartbeat"] != heartbeat:
        return None
    if sigil.decision(kind="isolated-fault", now=now, **evidence["values"]) == "fault":
        return evidence
    return None


def detect(sigil, journal, real, clock):
    now = clock()
    evidence = confirmed_fault(sigil, real, now)
    if evidence is None:
        return dict(status="no_fault")
    target = real.target
    event_id = evidence["heartbeat"]
    source = dict(
        event=dict(event_id=event_id, target=target, occurred_at_sec=evidence["values"]["metric_at"], now_sec=now,
                   max_obs_age_sec=120, observations=[
                       dict(obs_id=evidence["metric"], target=target, kind="metric", key="down",
                            observed_at_sec=evidence["values"]["metric_at"], is_refutation=False),
                   ]),
        candidates=[dict(cause_class="heartbeat_lost", target=target, supporting_obs_ids=[evidence["metric"]],
                         refuting_obs_ids=[], missing_keys=[])],
        runbooks=[isolated_runbook(target)],
        scope=dict(environment="isolated", expected_state="dead", units=1,
                   window_sec=real.config["window_sec"],
                   verification_ttl_sec=real.config["verification_ttl_sec"]),
        grant=dict(service=target, max_units=1),
    )
    plan = inspect_plan(sigil, source)
    if plan is None:
        return dict(status="held")
    plan_id = plan["plan_id"]
    if journal.latest(plan_id, "detection"):
        return dict(status="duplicate", plan_id=plan_id)
    journal.append(plan_id, "detection", now, dict(
        config=real.config, source=source, plan=plan, confirmation=binding(plan, source),
        evidence=evidence, beacon=real.beacon_status(),
    ))
    return dict(status="planned", plan_id=plan_id)


def serve(args, sigil, real, clock):
    token = os.environ["MAMORU_RECEIVER_BEARER"]
    if not token or not token.isascii() or any(char.isspace() for char in token):
        raise ValueError("invalid receiver bearer")
    expected = ("Bearer " + token).encode()

    class Receiver(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def do_POST(self):
            values = self.headers.get_all("Authorization", [])
            status, payload = 401, dict(status="unauthorized")
            if len(values) == 1 and hmac.compare_digest(values[0].encode(), expected):
                if self.path != "/events":
                    status, payload = 404, dict(status="not_found")
                elif (self.headers.get_all("Content-Length", []) not in ([], ["0"])
                      or "Transfer-Encoding" in self.headers):
                    status, payload = 400, dict(status="unexpected_body")
                else:
                    try:
                        with locked_journal(args.database) as journal:
                            payload = detect(sigil, journal, real, clock)
                        status = 200
                    except (OSError, sqlite3.Error, KeyError, TypeError, ValueError,
                            subprocess.SubprocessError):
                        status, payload = 503, dict(status="observation_unavailable")
            body = encode(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer((HOST, args.port), Receiver) as server:
        server.serve_forever()


def current_status(journal, plan_id, detection):
    plan = detection["plan"]
    result = journal.latest(plan_id, "result")
    receipt = journal.latest(plan_id, "receipt")
    intent = journal.latest(plan_id, "intent")
    issue = None
    if result and result["status"] == "recovered":
        issue = dict(title=f"{plan['target']} の heartbeat 停止原因を調査する",
                     evidence_refs=[detection["evidence"][key] for key in ("heartbeat", "metric")] + [
                         sample["ref"] for sample in result["observations"]],
                     impact="対象部品の heartbeat 停止と障害指標の悪化",
                     mitigation="承認付き Orchestra restart",
                     owning_component=plan["target"])
    return dict(plan=plan, confirmation=detection["confirmation"],
                result=result, receipt=receipt, intent=intent,
                approval=journal.latest(plan_id, "approval"),
                run_observed=journal.latest(plan_id, "run_observed"),
                verification=journal.latest(plan_id, "verifying"),
                evidence=detection["evidence"], beacon=detection["beacon"], issue_draft=issue)


def review_auto(args, sigil, journal, clock, real):
    source = plan_source(args, journal, real, getattr(args, "plan_id", None))
    plan = inspect_plan(sigil, source)
    if not plan or (plan["environment"] == "isolated") != bool(real):
        return dict(status="destination_mismatch")
    now = clock()
    expiry = now + require(args.ttl_sec, int)
    track = journal.approved_recoveries(
        plan["environment"], plan["target"], plan["action"],
        plan["runbook_id"], plan["runbook_version"], plan["runbook_digest"],
    )
    has_fail, has_int, has_comp, refs = parse_test_records(
        args.test_records, plan["environment"], plan["target"], plan["action"],
        plan["runbook_id"], plan["runbook_version"], plan["runbook_digest"],
    )
    owner = require(args.owner, str).strip()
    decision = sigil.decision(
        kind="review-auto-permit", now=now, expiry=expiry,
        owner_present=bool(owner), reversible=plan["reversible"],
        action=plan["action"], environment=plan["environment"],
        service=plan["target"], runbook_id=plan["runbook_id"],
        runbook_version=plan["runbook_version"], runbook_digest=plan["runbook_digest"],
        approved_recoveries=len(track), has_failure_test=has_fail,
        has_interruption_test=has_int, has_compensation_test=has_comp,
        max_units=plan["units"], budget=require(args.budget, int),
    )
    return dict(
        status=decision, plan=plan, owner=owner, now=now, expires_at_sec=expiry,
        budget=args.budget, approved_recoveries=len(track),
        track_record_plan_ids=track, test_record_refs=refs,
    )


def grant_auto(args, sigil, journal, clock, real):
    review = review_auto(args, sigil, journal, clock, real)
    now = clock()
    if review["status"] != "eligible":
        journal.append(
            review.get("plan", {}).get("plan_id", "auto-permit"),
            "auto_permit_refusal", now,
            dict(status=review["status"], owner=getattr(args, "owner", "")),
        )
        return dict(status=review["status"])
    plan = review["plan"]
    permit_body = dict(
        owner=review["owner"], environment=plan["environment"], target=plan["target"],
        action=plan["action"], runbook_id=plan["runbook_id"],
        runbook_version=plan["runbook_version"], runbook_digest=plan["runbook_digest"],
        max_units=plan["units"], budget=review["budget"],
        issued_at_sec=review["now"], expires_at_sec=review["expires_at_sec"],
        track_record_plan_ids=review["track_record_plan_ids"],
        test_record_refs=review["test_record_refs"],
    )
    permit_id = "permit-" + fingerprint(permit_body)[:16]
    permit = dict(permit_id=permit_id, **permit_body)
    journal.append(permit_id, "auto_permit", now, permit)
    return dict(status="permitted", permit_id=permit_id, permit=permit)


def revoke_auto(args, journal, clock):
    permit_id = require(args.permit_id, str).strip()
    owner = require(args.owner, str).strip()
    reason = require(args.reason, str).strip()
    if not permit_id or not owner or not reason or journal.permit_by_id(permit_id) is None:
        journal.append(permit_id or "auto-permit", "refusal", clock(), dict(status="revoke_refused"))
        return dict(status="revoke_refused")
    journal.append(permit_id, "permit_revocation", clock(), dict(
        permit_id=permit_id, owner=owner, reason=reason, requires_re_review=True,
    ))
    return dict(status="revoked", permit_id=permit_id)


def run(args, clock=lambda: int(time.time())):
    sigil = Sigil(args.sigil)
    config_path = getattr(args, "real_config", None)
    real = RealComponents(read_json(config_path)) if config_path else None
    if args.command == "serve":
        return serve(args, sigil, real, clock)
    if args.command == "inspect" and not real:
        source = read_json(args.input)
        plan = inspect_plan(sigil, source)
        if plan is None:
            return dict(status="held")
        return dict(status="planned", plan=plan, confirmation=binding(plan, source))

    with locked_journal(args.database) as journal:
        if args.command == "status":
            return dict(status="ok", plans={
                plan_id: current_status(journal, plan_id, detection)
                for plan_id, detection in journal.proposals().items()
            })
        if args.command == "inspect":
            source = plan_source(args, journal, real, args.plan_id)
            plan = inspect_plan(sigil, source)
            return dict(status="planned", plan=plan, confirmation=binding(plan, source))
        if args.command == "review-auto":
            return review_auto(args, sigil, journal, clock, real)
        if args.command == "grant-auto":
            return grant_auto(args, sigil, journal, clock, real)
        if args.command == "revoke-auto":
            return revoke_auto(args, journal, clock)
        if args.command == "execute":
            try:
                return dict(status=execute(args, sigil, journal, clock, real))
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                journal.append(args.plan_id, "interrupted", clock(), {})
                raise

        journal.append(args.plan_id, "approval_attempt", clock(), {})
        try:
            source = plan_source(args, journal, real, args.plan_id)
            plan = inspect_plan(sigil, source)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            journal.append(args.plan_id, "refusal", clock(), dict(status="invalid_approval_input"))
            raise
        now = clock()
        if (not plan or plan["plan_id"] != args.plan_id
                or (plan["environment"] == "isolated") != bool(real)
                or binding(plan, source) != args.confirm or not args.operator.strip()
                or not source["event"]["now_sec"] <= now < plan["expires_at_sec"]
                or journal.latest(args.plan_id, "approval")):
            journal.append(args.plan_id, "refusal", clock(), dict(status="approval_refused"))
            return dict(status="approval_refused")
        journal.append(args.plan_id, "approval", now, dict(
            plan=plan, binding=args.confirm, operator=args.operator, candidates=candidate_refs(source),
        ))
        return dict(status="approved")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigil", type=Path, required=True, help="compiled vigil.cli binary")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("inspect", "approve", "execute", "serve", "status",
                    "review-auto", "grant-auto", "revoke-auto"):
        sub = commands.add_parser(command)
        sub.add_argument("--database", type=Path)
        if command not in ("status", "revoke-auto"):
            sub.add_argument("--real-config", type=Path)
        if command in ("inspect", "approve", "execute", "review-auto", "grant-auto"):
            sub.add_argument("--input", type=Path)
            sub.add_argument("--plan-id")
        if command == "approve":
            sub.add_argument("--operator", required=True)
            sub.add_argument("--confirm", required=True)
        if command in ("review-auto", "grant-auto"):
            sub.add_argument("--test-records", type=Path, required=True)
            sub.add_argument("--owner", required=True)
            sub.add_argument("--budget", type=int, required=True)
            sub.add_argument("--ttl-sec", type=int, required=True)
        if command == "revoke-auto":
            sub.add_argument("--permit-id", required=True)
            sub.add_argument("--owner", required=True)
            sub.add_argument("--reason", default="manual_revoke")
        if command == "execute":
            sub.add_argument("--destination", type=Path)
            sub.add_argument("--observations", type=Path)
            sub.add_argument("--stop-file", type=Path, required=True)
        if command == "serve":
            sub.add_argument("--port", type=int, required=True)

    args = parser.parse_args()
    real = getattr(args, "real_config", None)
    if args.command == "serve" and not real:
        parser.error("serve requires --real-config")
    if args.command == "inspect" and not real:
        if args.input is None:
            parser.error("inspect requires --input or --real-config")
    elif args.database is None:
        parser.error("--database is required")
    if args.command in ("inspect", "approve", "execute", "review-auto", "grant-auto"):
        if (real or args.command in ("approve", "execute")) and not args.plan_id:
            parser.error("--plan-id is required")
        if args.command == "execute" and not real and not (args.destination and args.observations):
            parser.error("mock execute requires --destination and --observations")

    try:
        result = run(args)
    except sqlite3.Error:
        print(encode(dict(status="audit_unavailable")))
        return 2
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        print(encode(dict(status="boundary_error")))
        return 2
    print(encode(result))
    return 0 if result["status"] in ("planned", "approved", "recovered", "ok", "eligible", "permitted", "revoked") else 1


if __name__ == "__main__":
    raise SystemExit(main())
