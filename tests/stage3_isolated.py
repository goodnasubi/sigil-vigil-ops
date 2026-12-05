"""Run Mamoru with the real loopback Orchestra, Argus and Beacon binaries."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

sys.path.insert(0, str(Path(os.environ["ORCHESTRA_SOURCE"]) / "tests"))
from stage4_http import HOST, KEY, OPERATOR, bearer, free_ports, request, service, wait_for

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vigil_ops import Sigil, fingerprint


class ArgusQueryRelay(BaseHTTPRequestHandler):
    """Forward portal queries while keeping unrelated Orchestra telemetry out of the fixture DB."""

    def respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def do_GET(self):
        status, body = request(self.server.argus_port, self.path)
        self.respond(status, body.encode())

    def do_POST(self):
        if self.path != "/ingest":
            self.send_error(404)
            return
        rows = self.rfile.read(int(self.headers["Content-Length"])).splitlines()
        self.respond(200, json.dumps(dict(accepted=len(rows), rejected=0, reasons=[])).encode())

    def log_message(self, *args):
        pass


@contextmanager
def environment(**values):
    previous = {key: os.environ.get(key) for key in values}
    os.environ.update({key: str(value) for key, value in values.items()})
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def seed(argus, fault, heartbeat):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    rows = [dict(name="service_fault", type="gauge", value=fault),
            dict(name="service_impact", type="gauge", value=fault)]
    if heartbeat:
        rows.append(dict(name="heartbeat_ping", type="counter", value=1))
    body = "".join(json.dumps(dict(ts=ts, component="echo", labels={}, **row)) + "\n" for row in rows)
    connection = http.client.HTTPConnection(HOST, argus, timeout=5)
    try:
        connection.request("POST", "/ingest", body)
        response = connection.getresponse()
        result = json.loads(response.read())
        assert response.status == 200 and result["accepted"] == len(rows), result
    finally:
        connection.close()


def verify_decisions(vigil):
    sigil = Sigil(Path(vigil))
    fault = dict(kind="isolated-fault", now=100, heartbeat_at=70, metric_at=100,
                 heartbeat_dead=True, metric_raised=True)
    assert sigil.decision(**fault) == "fault"
    assert sigil.decision(**dict(fault, metric_at=94)) == "no_fault"
    assert sigil.decision(**dict(fault, heartbeat_dead=False)) == "no_fault"
    recovery = dict(kind="isolated-recovery", now=103, expiry=125, completed=100,
                    receipt="completed", window=2, target="echo", observed_target="echo")
    a = dict(at=102, ref="obs-a", indicator_recovered=True, user_healthy=True, impact_ok=True)
    b = dict(a, at=103, ref="obs-b")
    assert sigil.decision(**recovery, samples=[b]) == "verifying"
    assert sigil.decision(**recovery, samples=[a, b]) == "recovered"
    assert sigil.decision(**recovery, samples=[a, dict(b, impact_ok=False)]) == "verification_failed"
    assert sigil.decision(**dict(recovery, now=125), samples=[]) == "verification_expired"


def main(vigil, orchestra_binary, argus_binary, beacon_binary):
    verify_decisions(vigil)
    adapter = Path(__file__).resolve().parents[1] / "vigil_ops.py"
    with TemporaryDirectory() as directory, ExitStack() as stack:
        work = Path(directory)
        orchestra, argus, receiver = free_ports(3)
        stack.enter_context(service(
            argus_binary, [], work, ORCHESTRA_ARGUS_PORT=argus, ORCHESTRA_ARGUS_DB=work / "argus",
        ))
        wait_for(lambda: request(argus, "/healthz"), lambda response: response[0] == 200)
        relay = stack.enter_context(ThreadingHTTPServer((HOST, 0), ArgusQueryRelay))
        relay.argus_port = argus
        Thread(target=relay.serve_forever, daemon=True).start()
        stack.callback(relay.shutdown)
        role = f"[{work / 'orchestra'},--role,{OPERATOR},operator,"
        role += f"--component,echo,sha256:{'a' * 64}]"
        stack.enter_context(service(
            orchestra_binary, [role], work, ORCHESTRA_PORT=orchestra, ORCHESTRA_ARGUS_PORT=relay.server_port,
            ORCHESTRA_BEARER_KEY_HEX=KEY.hex(),
        ))
        wait_for(lambda: request(orchestra, "/"), lambda response: response[0] == 401)
        auth = {"Authorization": bearer(OPERATOR)}
        token = secrets.token_urlsafe(32)
        notify_auth = {"Authorization": "Bearer " + token}
        config = work / "config.json"
        config.write_text(json.dumps(dict(
            target="echo", fault_metric="service_fault", impact_metric="service_impact",
            orchestra_port=orchestra, argus_port=argus,
            window_sec=2, verification_ttl_sec=60, beacon=str(Path(beacon_binary).resolve()),
        )))
        db = work / "audit.sqlite"
        base = [sys.executable, str(adapter), "--sigil", vigil]
        db_args = ["--database", str(db)]
        real_args = [*db_args, "--real-config", str(config)]
        safelist = work / "safelist.json"
        safelist.write_text('{"schema_version":"v1","entries":[]}')
        sources = work / "sources.json"
        sources.write_text('{"schema_version":"v1","sources":["echo"]}')
        beacon_state = work / "beacon"
        beacon_state.mkdir()

        def call(command, args, *extra):
            result = subprocess.run([*base, command, *args, *extra], capture_output=True, text=True, timeout=15)
            assert result.stdout, (result.returncode, result.stderr)
            return json.loads(result.stdout)

        def notify(headers=notify_auth):
            status, body = request(receiver, "/events", headers, "POST")
            return status, json.loads(body)

        def health():
            status, body = request(argus, "/api/components")
            assert status == 200, body
            return json.loads(body)["components"]

        stack.enter_context(environment(
            MAMORU_ORCHESTRA_BEARER=auth["Authorization"].removeprefix("Bearer "),
            MAMORU_RECEIVER_BEARER=token, BEACON_STATE=beacon_state,
            BEACON_SAFELIST=safelist, BEACON_SOURCES=sources, BEACON_ACTOR="mamoru-test",
        ))
        receiver_args = [*base[1:], "serve", *real_args, "--port", str(receiver)]
        seed(argus, 0, True)
        with service(sys.executable, receiver_args, work):
            wait_for(lambda: notify({}), lambda response: response[0] == 401)
            assert request(receiver, "/events", notify_auth, "POST", {"action": "restart"})[0] == 400
            assert notify()[1]["status"] == "no_fault"
            # Let the test heartbeat lapse before reporting a fresh fault metric.
            time.sleep(30)
            wait_for(health, lambda rows: any(row["status"] == "dead" for row in rows))
            seed(argus, 1, False)
            status, detection = notify()
            assert status == 200 and detection["status"] == "planned", (status, detection)
            plan_id = detection["plan_id"]
            assert notify()[1] == dict(status="duplicate", plan_id=plan_id)

        with service(sys.executable, receiver_args, work):
            wait_for(notify, lambda response: response[0] == 200)
            assert notify()[1]["status"] == "duplicate"
            plan_args = [*real_args, "--plan-id", plan_id]
            execute = [*plan_args, "--stop-file", str(work / "stop")]
            before = call("status", db_args)["plans"][plan_id]
            assert before["beacon"]["active_indicators"] == 0, before
            assert before["intent"] is None
            assert call("execute", execute)["status"] == "approval_required"
            assert request(orchestra, "/api/v1/workflows/mamoru-restart", auth)[0] == 404
            inspect = call("inspect", plan_args)
            assert call("approve", plan_args, "--operator", "test", "--confirm",
                        inspect["confirmation"])["status"] == "approved"
            approval = call("status", db_args)["plans"][plan_id]["approval"]
            run_id = "mamoru-" + fingerprint(approval)[:56]
            seed(argus, 1, False)
            # Exit the Mamoru process immediately after the real POST returns.
            interrupted = """import os
from unittest.mock import patch
from real_components import RealComponents
from vigil_ops import main

submit = RealComponents.submit

def submit_and_exit(self, run_id):
    submit(self, run_id)
    os._exit(75)

with patch.object(RealComponents, "submit", submit_and_exit):
    main()
"""
            stopped = subprocess.run(
                [sys.executable, "-c", interrupted, *base[2:], "execute", *execute],
                cwd=adapter.parent, capture_output=True, text=True, timeout=15,
            )
            assert stopped.returncode == 75, (stopped.stdout, stopped.stderr)
            saved = call("status", db_args)["plans"][plan_id]
            assert saved["intent"]["request_id"] == run_id and saved["receipt"] is None

        # A fresh process must reconcile the original Run from the persisted intent.
        def receipt():
            status = call("execute", execute)["status"]
            assert status in ("awaiting_run", "verifying"), status
            return call("status", db_args)["plans"][plan_id]["receipt"]
        observed = wait_for(receipt, lambda value: value and value["state"] == "succeeded")
        assert observed["request_id"] == run_id
        assert observed["component"]["state"] == "running"
        assert isinstance(observed["component"]["restarts"], int)
        assert json.loads(request(orchestra, f"/api/v1/runs/{run_id}", auth)[1])["state"] == "succeeded"

        stopped = Event()

        def emit_recovery():
            while not stopped.is_set():
                seed(argus, 0, True)
                stopped.wait(max(0, 1 - time.time() % 1))

        def recovery():
            status = call("execute", execute)["status"]
            assert status in ("verifying", "recovered"), status
            return status

        with ThreadPoolExecutor(max_workers=1) as pool:
            fixture = pool.submit(emit_recovery)
            try:
                wait_for(recovery, lambda status: status == "recovered", timeout=50)
            finally:
                stopped.set()
                fixture.result()
        assert call("execute", execute)["status"] == "duplicate"
        result = call("status", db_args)["plans"][plan_id]
        assert len(result["result"]["observations"]) >= 2
        assert result["issue_draft"]["owning_component"] == "echo"
        assert result["issue_draft"]["evidence_refs"]
        assert result["intent"]["before"]["state"] == "stopped"
        assert result["receipt"]["component"]["restarts"] == 0
        print("Isolated detection, approval, one Run, reconciliation and recovery passed.")


if __name__ == "__main__":
    main(*sys.argv[1:])
