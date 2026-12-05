import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest


class OptimizationTests(unittest.TestCase):
    def setUp(self):
        self.cli = Path(os.environ["VIGIL_SIGIL"]).resolve()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.input = self.root / "evidence.json"
        self.now = int(time.time())
        self.payload = {
            "policy": dict(min_window_sec=14 * 86400, max_age_sec=300,
                           min_slo_margin_bps=200, ttl_sec=900),
            "candidate": dict(target="worker", current_units=8, proposed_units=4,
                              monthly_savings_minor=1200, currency="JPY",
                              estimate_ref="cost/2026-12", impact="バッチの実行枠を縮小",
                              rollback="割当を 8 に戻す"),
            "snapshot": dict(target="worker", at_sec=self.now, state="healthy",
                             state_ref="health/1", assessed_proposed_units=4,
                             dependencies_ok=True, dependency_ref="deps/1",
                             redundancy_ok=True, redundancy_ref="replicas/1"),
            "usage": [
                dict(target="worker", start_sec=self.now - 14 * 86400,
                     end_sec=self.now - 7 * 86400, ref_id="usage/1",
                     allocated_units=8, peak_used_units=3, slo_margin_bps=400,
                     includes_load_peak=True, includes_scheduled_work=False),
                dict(target="worker", start_sec=self.now - 7 * 86400,
                     end_sec=self.now, ref_id="usage/2",
                     allocated_units=8, peak_used_units=2, slo_margin_bps=300,
                     includes_load_peak=False, includes_scheduled_work=True),
            ],
        }

    def call(self, command, payload):
        self.input.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        before = self.input.read_bytes()
        result = subprocess.run(
            [self.cli, command, "--input", self.input], cwd=self.root,
            capture_output=True, text=True, check=True, timeout=30,
        )
        self.assertEqual(self.input.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [self.input])
        return result.stdout

    def optimize(self):
        return json.loads(self.call("optimize", self.payload))

    def assert_held(self, reason):
        self.assertEqual(self.optimize(), dict(status="held", reason=reason))

    def test_continuous_overallocation_emits_evidence_and_caps_expiry(self):
        proposal = self.optimize()
        self.assertEqual(proposal, {
            **self.payload["candidate"],
            "status": "proposed",
            "suggestion": "reduce_allocation",
            "usage_refs": ["usage/1", "usage/2"],
            "state_ref": "health/1",
            "dependency_ref": "deps/1",
            "redundancy_ref": "replicas/1",
            "window_start_sec": self.now - 14 * 86400,
            "window_end_sec": self.now,
            "peak_used_units": 3,
            "worst_slo_margin_bps": 300,
            "expires_at_sec": self.now + 300,
        })

    def test_stop_requires_zero_use_across_entire_window(self):
        self.payload["candidate"]["proposed_units"] = 0
        self.payload["snapshot"]["assessed_proposed_units"] = 0
        self.assert_held("resource_in_use")
        for bucket in self.payload["usage"]:
            bucket["peak_used_units"] = 0
        self.assertEqual(self.optimize()["suggestion"], "stop_unused")

    def test_incident_and_recovery_are_held(self):
        for state in ("incident", "recovering", "unknown"):
            with self.subTest(state=state):
                self.payload["snapshot"]["state"] = state
                self.assert_held("target_not_healthy")

    def test_gap_missing_peak_and_missing_periodic_work_are_held(self):
        samples = self.payload["usage"]
        for index, key, value in (
            (0, "end_sec", samples[0]["end_sec"] - 1),
            (0, "start_sec", samples[0]["start_sec"] + 1),
            (0, "includes_load_peak", False),
            (1, "includes_scheduled_work", False),
            (1, "target", "other"),
            (1, "allocated_units", 6),
        ):
            with self.subTest(key=key):
                original = samples[index][key]
                samples[index][key] = value
                self.assert_held("incomplete_observation")
                samples[index][key] = original
        del samples[0]["slo_margin_bps"]
        self.assertEqual(self.optimize()["status"], "held")

    def test_stale_or_future_state_is_held(self):
        for at in (self.now - 300, self.now + 3600):
            with self.subTest(at=at):
                self.payload["snapshot"]["at_sec"] = at
                self.assert_held("missing_target_state")

    def test_insufficient_slo_and_capacity_are_held(self):
        self.payload["usage"][0]["slo_margin_bps"] = 199
        self.assert_held("insufficient_slo_margin")
        self.payload["usage"][0]["slo_margin_bps"] = 300
        self.payload["usage"][0]["peak_used_units"] = 4
        self.assert_held("insufficient_capacity")

    def test_dependencies_and_redundancy_must_cover_proposed_allocation(self):
        snapshot = self.payload["snapshot"]
        snapshot["dependencies_ok"] = False
        self.assert_held("dependencies_unconfirmed")
        snapshot["dependencies_ok"] = True
        snapshot["redundancy_ok"] = False
        self.assert_held("redundancy_unconfirmed")
        snapshot["redundancy_ok"] = True
        snapshot["redundancy_ref"] = ""
        self.assert_held("redundancy_unconfirmed")
        snapshot["redundancy_ref"] = "replicas/1"
        snapshot["assessed_proposed_units"] = 3
        self.assert_held("dependencies_unconfirmed")

    def test_recovery_permissions_cannot_authorize_optimization(self):
        for proposed_units in (4, 0):
            with self.subTest(proposed_units=proposed_units):
                self.payload["candidate"]["proposed_units"] = proposed_units
                self.payload["snapshot"]["assessed_proposed_units"] = proposed_units
                if proposed_units == 0:
                    for bucket in self.payload["usage"]:
                        bucket["peak_used_units"] = 0
                proposal = self.optimize()
                action = proposal["suggestion"]
                target = proposal["target"]

                self.input.write_text(json.dumps(proposal))
                attempt = subprocess.run(
                    [self.cli, "execution-plan", "--input", self.input],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                self.assertEqual(attempt.returncode, 1)
                self.assertEqual(attempt.stdout, "")

                approval = dict(kind="authorize", now=self.now, expiry=self.now + 60,
                                stopped=False, approved="binding", current="binding",
                                action=action, environment="mock", service=target,
                                granted_service=target, units=1, limit=1)
                self.assertEqual(self.call("execution-decision", approval).strip(),
                                 "permission_denied")
                permit = dict(kind="authorize-auto", now=self.now, expiry=self.now + 60,
                              permit_expiry=self.now + 60, stopped=False, permit_active=True,
                              revoked=False, unexpected_fallback=False, permit_env="mock",
                              plan_env="mock", permit_service=target, plan_service=target,
                              granted_service=target, permit_action="restart", plan_action=action,
                              permit_runbook_id="restart", plan_runbook_id="restart",
                              permit_version="1", plan_version="1", permit_digest="same",
                              plan_digest="same", units=1, permit_max_units=1, grant_max_units=1,
                              used_budget=0, max_budget=1)
                self.assertEqual(self.call("execution-decision", permit).strip(), "scope_changed")
                permit["permit_action"] = action
                self.assertEqual(self.call("execution-decision", permit).strip(), "permission_denied")
