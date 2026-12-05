import json
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest

from vigil_ops import run, runbook_digest


class AutoExecutionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = 1000
        self.args = SimpleNamespace(
            sigil=Path(os.environ["VIGIL_SIGIL"]),
            input=self.root / "input.json",
            database=self.root / "audit.sqlite",
            destination=self.root / "destination.json",
            observations=self.root / "observations.json",
            stop_file=self.root / "stop",
            test_records=self.root / "tests.json",
            plan_id="event-1:restart@1",
            operator="operator-1",
            owner="ops-owner-1",
            budget=2,
            ttl_sec=60,
            permit_id="",
            reason="manual_revoke",
            command="inspect",
        )
        self.source = self.make_source("event-1", "api", version="1", now=self.now)
        self.write(self.args.input, self.source)
        self.destination("api", "completed")

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value))

    @staticmethod
    def make_source(event_id, target, version="1", now=1000, reversible=True, units=1, max_units=1):
        rb = {
            "runbook_id": "restart",
            "version": version,
            "cause_class": "fault",
            "target_selector": target,
            "required_obs_keys": ["down"],
            "excluded_obs_keys": [],
            "action": "restart",
            "ttl_sec": 20,
            "reversible": reversible,
        }
        rb["digest"] = rb["expected_digest"] = runbook_digest(rb)
        return {
            "event": {
                "event_id": event_id,
                "target": target,
                "occurred_at_sec": now - 1,
                "now_sec": now,
                "max_obs_age_sec": 10,
                "observations": [
                    {
                        "obs_id": f"fault-{event_id}",
                        "target": target,
                        "kind": "metric",
                        "key": "down",
                        "observed_at_sec": now - 1,
                        "is_refutation": False,
                    },
                ],
            },
            "candidates": [
                {
                    "cause_class": "fault",
                    "target": target,
                    "supporting_obs_ids": [f"fault-{event_id}"],
                    "refuting_obs_ids": [],
                    "missing_keys": [],
                },
            ],
            "runbooks": [rb],
            "scope": {
                "environment": "mock",
                "expected_state": "down",
                "units": units,
                "window_sec": 2,
                "verification_ttl_sec": 10,
            },
            "grant": {"service": target, "max_units": max_units},
        }

    def destination(self, target, receipt):
        self.write(self.args.destination, dict(target=target, state="down", receipt=receipt))

    def evidence(self, target, start_at, healthy=True):
        samples = [
            dict(
                at=at,
                ref=f"observe:{target}:{at}",
                indicator_recovered=True,
                user_healthy=healthy,
                impact_ok=True,
            )
            for at in (start_at, start_at + 1)
        ]
        self.write(self.args.observations, dict(target=target, samples=samples))

    def write_test_records(self, source, kinds=("failure", "interruption", "compensation")):
        rb = source["runbooks"][0]
        target = source["event"]["target"]
        records = [
            {
                "kind": kind,
                "ref": f"test:{target}:{kind}:ok",
                "environment": "mock",
                "target": target,
                "action": rb["action"],
                "runbook_id": rb["runbook_id"],
                "runbook_version": rb["version"],
                "runbook_digest": rb["digest"],
                "passed": True,
            }
            for kind in kinds
        ]
        self.write(self.args.test_records, dict(records=records))

    def call(self, command):
        self.args.command = command
        return run(self.args, lambda: self.now)

    def receipts(self):
        with sqlite3.connect(self.args.database) as db:
            return db.execute("SELECT COUNT(*) FROM mock_receipt").fetchone()[0]

    def establish_track_record(self):
        self.args.confirm = self.call("inspect")["confirmation"]
        self.assertEqual(self.call("approve")["status"], "approved")
        self.assertEqual(self.call("execute")["status"], "verifying")
        self.now += 2
        self.evidence("api", self.now - 1)
        self.assertEqual(self.call("execute")["status"], "recovered")

    def grant_for_api(self, budget=2, ttl_sec=60):
        self.establish_track_record()
        self.write_test_records(self.source)
        self.args.budget = budget
        self.args.ttl_sec = ttl_sec
        review = self.call("review-auto")
        self.assertEqual(review["status"], "eligible")
        self.assertEqual(review["approved_recoveries"], 1)
        granted = self.call("grant-auto")
        self.assertEqual(granted["status"], "permitted")
        return granted["permit_id"]

    def test_default_empty_permit_requires_approval(self):
        self.assertEqual(self.call("execute")["status"], "approval_required")
        self.assertEqual(self.receipts(), 0)

    def test_review_requires_track_record_test_records_owner_and_reversibility(self):
        self.write_test_records(self.source)
        self.assertEqual(self.call("review-auto")["status"], "insufficient_track_record")
        self.assertEqual(self.call("grant-auto")["status"], "insufficient_track_record")

        self.establish_track_record()
        self.write_test_records(self.source, kinds=("failure", "interruption"))
        self.assertEqual(self.call("review-auto")["status"], "missing_test_records")

        self.write_test_records(self.source)
        self.args.owner = "   "
        self.assertEqual(self.call("review-auto")["status"], "owner_required")
        self.args.owner = "ops-owner-1"

        non_rev = self.make_source("event-nr", "api", now=self.now, reversible=False)
        self.write(self.args.input, non_rev)
        self.assertEqual(self.call("review-auto")["status"], "operation_not_allowed")

    def test_scoped_activation_only_enables_permitted_target(self):
        self.grant_for_api(budget=2)

        # Permitted target "api" executes automatically
        self.now += 5
        src_api = self.make_source("event-2", "api", now=self.now)
        self.write(self.args.input, src_api)
        self.args.plan_id = "event-2:restart@1"
        self.assertEqual(self.call("execute")["status"], "verifying")
        self.now += 2
        self.evidence("api", self.now - 1)
        self.assertEqual(self.call("execute")["status"], "recovered")
        self.assertEqual(self.receipts(), 2)

        # Unpermitted target "worker" still requires human approval
        self.now += 5
        src_worker = self.make_source("event-w1", "worker", now=self.now)
        self.write(self.args.input, src_worker)
        self.destination("worker", "completed")
        self.args.plan_id = "event-w1:restart@1"
        self.assertEqual(self.call("execute")["status"], "approval_required")
        self.assertEqual(self.receipts(), 2)

    def test_revoke_blocks_auto_execution(self):
        permit_id = self.grant_for_api(budget=2)
        self.args.permit_id = permit_id
        self.assertEqual(self.call("revoke-auto")["status"], "revoked")

        self.now += 5
        src = self.make_source("event-2", "api", now=self.now)
        self.write(self.args.input, src)
        self.args.plan_id = "event-2:restart@1"
        self.assertEqual(self.call("execute")["status"], "permit_revoked")
        self.assertEqual(self.receipts(), 1)

    def test_version_change_blocks_and_revokes_permit(self):
        permit_id = self.grant_for_api(budget=2)
        self.now += 5
        src_v2 = self.make_source("event-v2", "api", version="2", now=self.now)
        self.write(self.args.input, src_v2)
        self.args.plan_id = "event-v2:restart@2"
        self.assertEqual(self.call("execute")["status"], "version_changed")
        self.assertEqual(self.receipts(), 1)

        # Even if reverted to v1, permit was revoked and requires re-review
        self.now += 2
        src_v1 = self.make_source("event-v1-again", "api", version="1", now=self.now)
        self.write(self.args.input, src_v1)
        self.args.plan_id = "event-v1-again:restart@1"
        self.assertEqual(self.call("execute")["status"], "permit_revoked")
        self.assertEqual(self.receipts(), 1)

    def test_budget_exceeded_and_expiry_and_stop_switch(self):
        self.grant_for_api(budget=1, ttl_sec=30)

        # Stop switch blocks before consuming budget
        self.now += 2
        src1 = self.make_source("event-s1", "api", now=self.now)
        self.write(self.args.input, src1)
        self.args.plan_id = "event-s1:restart@1"
        self.args.stop_file.touch()
        self.assertEqual(self.call("execute")["status"], "stop_switch")
        self.assertEqual(self.receipts(), 1)
        self.args.stop_file.unlink()

        # First auto execution succeeds and consumes budget=1
        self.now += 2
        src2 = self.make_source("event-b1", "api", now=self.now)
        self.write(self.args.input, src2)
        self.args.plan_id = "event-b1:restart@1"
        self.assertEqual(self.call("execute")["status"], "verifying")
        self.now += 2
        self.evidence("api", self.now - 1)
        self.assertEqual(self.call("execute")["status"], "recovered")
        self.assertEqual(self.receipts(), 2)

        # Second auto execution is blocked by budget_exceeded
        self.now += 2
        src3 = self.make_source("event-b2", "api", now=self.now)
        self.write(self.args.input, src3)
        self.args.plan_id = "event-b2:restart@1"
        self.assertEqual(self.call("execute")["status"], "budget_exceeded")
        self.assertEqual(self.receipts(), 2)

        # Expired permit blocks even if a fresh permit with budget=2 expires
        self.now += 50
        src4 = self.make_source("event-exp", "api", now=self.now)
        self.write(self.args.input, src4)
        self.args.plan_id = "event-exp:restart@1"
        self.assertEqual(self.call("execute")["status"], "permit_expired")
        self.assertEqual(self.receipts(), 2)

    def test_unexpected_result_falls_back_to_approval_only(self):
        self.grant_for_api(budget=3)

        # Auto execution hits partial_success -> permit auto-revoked
        self.now += 5
        src_fail = self.make_source("event-fail", "api", now=self.now)
        self.write(self.args.input, src_fail)
        self.destination("api", "partial")
        self.args.plan_id = "event-fail:restart@1"
        self.assertEqual(self.call("execute")["status"], "partial_success")
        self.assertEqual(self.receipts(), 2)

        # Next auto execution is blocked until re-review
        self.now += 5
        src_next = self.make_source("event-next", "api", now=self.now)
        self.write(self.args.input, src_next)
        self.destination("api", "completed")
        self.args.plan_id = "event-next:restart@1"
        self.assertEqual(self.call("execute")["status"], "approval_required_after_unexpected")
        self.assertEqual(self.receipts(), 2)

        # Operator can still fall back to human-approved execution immediately
        self.now += 2
        src_manual = self.make_source("event-manual", "api", now=self.now)
        self.write(self.args.input, src_manual)
        self.args.plan_id = "event-manual:restart@1"
        self.args.confirm = self.call("inspect")["confirmation"]
        self.assertEqual(self.call("approve")["status"], "approved")
        self.assertEqual(self.call("execute")["status"], "verifying")
        self.now += 2
        self.evidence("api", self.now - 1)
        self.assertEqual(self.call("execute")["status"], "recovered")
        self.assertEqual(self.receipts(), 3)

    def test_unavailable_audit_blocks_auto_dispatch(self):
        self.grant_for_api(budget=2)
        with sqlite3.connect(self.args.database) as db:
            db.executescript("""
                CREATE TRIGGER fail_auto_intent BEFORE INSERT ON audit
                WHEN NEW.kind = 'intent'
                BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;
            """)
        self.now += 5
        src = self.make_source("event-audit", "api", now=self.now)
        self.write(self.args.input, src)
        self.args.plan_id = "event-audit:restart@1"
        with self.assertRaises(sqlite3.Error):
            self.call("execute")
        self.assertEqual(self.receipts(), 1)


if __name__ == "__main__":
    unittest.main()
