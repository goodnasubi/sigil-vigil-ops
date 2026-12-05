import json
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vigil_ops import Journal, MockDestination, run, runbook_digest


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.now = 1000
        self.args = SimpleNamespace(
            sigil=Path(os.environ["VIGIL_SIGIL"]), input=root / "input.json",
            database=root / "audit.sqlite", destination=root / "destination.json",
            observations=root / "observations.json", stop_file=root / "stop",
            plan_id="event:restart@1", operator="test-operator", command="inspect",
        )
        self.source = {
            "event": {
                "event_id": "event", "target": "api", "occurred_at_sec": 999,
                "now_sec": self.now, "max_obs_age_sec": 10, "observations": [
                    {"obs_id": "fault", "target": "api", "kind": "metric", "key": "down",
                     "observed_at_sec": 999, "is_refutation": False},
                ],
            },
            "candidates": [
                {"cause_class": "fault", "target": "api", "supporting_obs_ids": ["fault"],
                 "refuting_obs_ids": [], "missing_keys": []},
            ],
            "runbooks": [
                {"runbook_id": "restart", "version": "1", "cause_class": "fault",
                 "target_selector": "api", "required_obs_keys": ["down"],
                 "excluded_obs_keys": [], "action": "restart", "ttl_sec": 10},
            ],
            "scope": {"environment": "mock", "expected_state": "down", "units": 1,
                      "window_sec": 2, "verification_ttl_sec": 10},
            "grant": {"service": "api", "max_units": 1},
        }
        runbook = self.source["runbooks"][0]
        runbook["digest"] = runbook["expected_digest"] = runbook_digest(runbook)
        self.write(self.args.input, self.source)
        self.destination("completed")
        self.args.confirm = self.call("inspect")["confirmation"]
        self.assertEqual(self.call("approve")["status"], "approved")

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value))

    def destination(self, receipt):
        self.write(self.args.destination, dict(target="api", state="down", receipt=receipt))

    def call(self, command="execute"):
        self.args.command = command
        return run(self.args, lambda: self.now)

    def receipts(self):
        with sqlite3.connect(self.args.database) as db:
            return db.execute("SELECT COUNT(*) FROM mock_receipt").fetchone()[0]

    def evidence(self, healthy=True):
        samples = [
            dict(at=at, ref=f"observe:{at}", indicator_recovered=True,
                 user_healthy=healthy, impact_ok=True)
            for at in (1001, 1002)
        ]
        self.write(self.args.observations, dict(target="api", samples=samples))

    def test_completion_requires_independent_window_and_duplicate_does_not_dispatch(self):
        self.assertEqual(self.call()["status"], "verifying")
        self.now = 1002
        self.evidence()
        self.assertEqual(self.call()["status"], "recovered")
        self.assertEqual(self.call()["status"], "duplicate")
        self.assertEqual(self.receipts(), 1)
        with sqlite3.connect(self.args.database) as db:
            kinds = [row[0] for row in db.execute("SELECT kind FROM audit ORDER BY sequence")]
            self.assertLess(kinds.index("intent"), kinds.index("receipt"))
            self.assertLess(kinds.index("receipt"), kinds.index("result"))
            with self.assertRaises(sqlite3.Error):
                db.execute("DELETE FROM audit")

    def test_expired(self):
        self.now = 1010
        self.assertEqual(self.call()["status"], "expired")
        self.assertEqual(self.receipts(), 0)

    def test_changed_grant(self):
        self.source["grant"]["service"] = "another"
        self.write(self.args.input, self.source)
        self.assertEqual(self.call()["status"], "conditions_changed")
        self.assertEqual(self.receipts(), 0)

    def test_stop_switch(self):
        self.args.stop_file.touch()
        self.assertEqual(self.call()["status"], "stop_switch")
        self.assertEqual(self.receipts(), 0)

    def test_unavailable_audit_blocks_dispatch(self):
        with sqlite3.connect(self.args.database) as db:
            db.executescript("""
                CREATE TRIGGER fail_intent BEFORE INSERT ON audit
                WHEN NEW.kind = 'intent'
                BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;
            """)
        with self.assertRaises(sqlite3.Error):
            self.call()
        self.assertEqual(self.receipts(), 0)

    def test_partial_success_hands_off(self):
        self.destination("partial")
        self.assertEqual(self.call()["status"], "partial_success")
        self.assertEqual(self.call()["status"], "duplicate")
        self.assertEqual(self.receipts(), 1)

    def test_unknown_state_hands_off(self):
        self.destination("unknown")
        self.assertEqual(self.call()["status"], "unknown_state")
        self.assertEqual(self.receipts(), 1)

    def test_restart_after_intent_does_not_resend(self):
        with patch.object(MockDestination, "submit", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.call()
        self.assertEqual(self.call()["status"], "unknown_state")
        self.assertEqual(self.receipts(), 0)

    def test_restart_after_dispatch_reconciles_existing_receipt(self):
        original = Journal.append

        def interrupt(journal, plan_id, kind, now, data):
            if kind == "receipt":
                raise SystemExit
            original(journal, plan_id, kind, now, data)

        with patch.object(Journal, "append", interrupt):
            with self.assertRaises(SystemExit):
                self.call()
        self.now = 1002
        self.evidence()
        self.args.destination.unlink()
        self.assertEqual(self.call()["status"], "recovered")
        self.assertEqual(self.receipts(), 1)

    def test_unhealthy_observation_stops(self):
        self.assertEqual(self.call()["status"], "verifying")
        self.now = 1002
        self.evidence(healthy=False)
        self.assertEqual(self.call()["status"], "verification_failed")

    def test_missing_observation_stops(self):
        self.assertEqual(self.call()["status"], "verifying")
        self.now = 1002
        self.assertEqual(self.call()["status"], "verification_failed")


if __name__ == "__main__":
    unittest.main()
