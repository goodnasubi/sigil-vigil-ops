#!/usr/bin/env python3
"""Linux host adapter for the stage 2 mock execution CLI."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time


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


def inspect_plan(sigil, source, current=None):
    proposal = sigil.plan(source, current)
    if proposal["status"] != "planned":
        return None
    scope = source["scope"]
    expected = require(scope["expected_state"], str)
    plan = {
        **proposal,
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


def outcome(journal, plan_id, now, status, **details):
    journal.append(plan_id, "result", now, dict(status=status, **details))
    return status


def execute(args, sigil, journal, clock):
    plan_id = args.plan_id
    journal.append(plan_id, "attempt", clock(), {})
    final = journal.latest(plan_id, "result")
    if final:
        journal.append(plan_id, "duplicate", clock(), final)
        return "duplicate"
    request = journal.latest(plan_id, "intent")
    destination = MockDestination(journal, args.destination, clock)
    if request is None:
        approval = journal.latest(plan_id, "approval")
        if approval is None:
            journal.append(plan_id, "refusal", clock(), dict(status="approval_required"))
            return "approval_required"

        source = read_json(args.input)
        plan = inspect_plan(sigil, source)
        live = inspect_plan(sigil, source, clock())
        approved_plan = approval["plan"]
        if live:
            live["expires_at_sec"] = approved_plan["expires_at_sec"]
        grant = source["grant"]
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

        request = dict(request_id=fingerprint(approval), plan=approved_plan,
                       principal="vigil-mock-executor", operator=approval["operator"])
        journal.append(plan_id, "intent", clock(), request)
        now = clock()
        if now >= approved_plan["expires_at_sec"] or os.path.lexists(args.stop_file):
            return outcome(journal, plan_id, now, "dispatch_stopped", handoff=True)
        destination.submit(request)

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
    return outcome(journal, plan_id, clock(), status, handoff=status != "recovered", **details)


def run(args, clock=lambda: int(time.time())):
    sigil = Sigil(args.sigil)
    if args.command == "inspect":
        source = read_json(args.input)
        plan = inspect_plan(sigil, source)
        if plan is None:
            return dict(status="held")
        return dict(status="planned", plan=plan, confirmation=binding(plan, source))

    database = args.database.resolve()
    with database.with_suffix(database.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        journal = Journal(database)
        try:
            if args.command == "execute":
                try:
                    return dict(status=execute(args, sigil, journal, clock))
                except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                    journal.append(args.plan_id, "interrupted", clock(), {})
                    raise

            journal.append(args.plan_id, "approval_attempt", clock(), {})
            try:
                source = read_json(args.input)
                plan = inspect_plan(sigil, source)
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                journal.append(args.plan_id, "refusal", clock(), dict(status="invalid_approval_input"))
                raise
            now = clock()
            if (not plan or plan["plan_id"] != args.plan_id
                    or binding(plan, source) != args.confirm or not args.operator.strip()
                    or not source["event"]["now_sec"] <= now < plan["expires_at_sec"]
                    or journal.latest(args.plan_id, "approval")):
                journal.append(args.plan_id, "refusal", clock(), dict(status="approval_refused"))
                return dict(status="approval_refused")
            journal.append(args.plan_id, "approval", now, dict(
                plan=plan, binding=args.confirm, operator=args.operator, candidates=candidate_refs(source),
            ))
            return dict(status="approved")
        finally:
            journal.db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigil", type=Path, required=True, help="compiled vigil.cli binary")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("inspect", "approve", "execute"):
        sub = commands.add_parser(command)
        sub.add_argument("--input", type=Path, required=True)
        if command != "inspect":
            sub.add_argument("--database", type=Path, required=True)
            sub.add_argument("--plan-id", required=True)
        if command == "approve":
            sub.add_argument("--operator", required=True)
            sub.add_argument("--confirm", required=True)
        if command == "execute":
            for option in ("destination", "observations", "stop-file"):
                sub.add_argument(f"--{option}", type=Path, required=True)

    try:
        result = run(parser.parse_args())
    except sqlite3.Error:
        print(encode(dict(status="audit_unavailable")))
        return 2
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        print(encode(dict(status="boundary_error")))
        return 2
    print(encode(result))
    return 0 if result["status"] in ("planned", "approved", "recovered") else 1


if __name__ == "__main__":
    raise SystemExit(main())
