"""Loopback Orchestra, Argus and Beacon boundaries for the isolated lane."""

from datetime import datetime, timezone
import http.client
import json
import math
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode


WORKFLOW = "mamoru-restart"
HOST = "127.0.0.1"
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,63}")


def request(port, path, *, bearer=None, data=None, timeout=3):
    headers = {"Accept": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if data is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection(HOST, port, timeout=timeout)
    try:
        connection.request("POST" if data is not None else "GET", path,
                           body=json.dumps(data) if data is not None else None, headers=headers)
        response = connection.getresponse()
        body = response.read(1048577)
        if len(body) > 1048576:
            raise ValueError("response too large")
        return response.status, json.loads(body)
    except (OSError, http.client.HTTPException) as error:
        raise ValueError("loopback request unavailable") from error
    finally:
        connection.close()


def component(data, key, target):
    matches = [entry for entry in data["components"] if entry[key] == target]
    if len(matches) != 1:
        raise ValueError("target missing or ambiguous")
    return matches[0]


class RealComponents:
    def __init__(self, config):
        self.config = config
        self.target = config["target"]
        self.metric = config["fault_metric"]
        self.impact = config["impact_metric"]
        if not all(IDENTIFIER.fullmatch(value) for value in (self.target, self.metric, self.impact)):
            raise ValueError("invalid target or metric")
        if len({self.metric, self.impact, "heartbeat_ping"}) != 3:
            raise ValueError("heartbeat, fault and impact metrics must be distinct")
        for key in ("orchestra_port", "argus_port"):
            if type(config[key]) is not int or not 0 < config[key] <= 65535:
                raise ValueError("invalid loopback port")
        if config["orchestra_port"] == config["argus_port"]:
            raise ValueError("Orchestra and Argus must use distinct ports")
        if "beacon" in config and not Path(config["beacon"]).is_absolute():
            raise ValueError("Beacon binary path must be absolute")
        if (type(config["window_sec"]) is not int or type(config["verification_ttl_sec"]) is not int
                or not 0 < config["window_sec"] < config["verification_ttl_sec"] <= 3600):
            raise ValueError("invalid recovery window")

    def orchestra(self, path, data=None, *, timeout=3):
        return request(self.config["orchestra_port"], "/api/v1/" + path,
                       bearer=os.environ["MAMORU_ORCHESTRA_BEARER"], data=data, timeout=timeout)

    def argus(self, path):
        status, data = request(self.config["argus_port"], "/api/" + path)
        if status != 200:
            raise ValueError("Argus query failed")
        return data

    def health(self):
        try:
            status, portal = self.orchestra("portal", timeout=1)
        except ValueError:
            status, portal = 503, {}
        if status not in (200, 503):
            raise ValueError("Orchestra portal refused request")
        data = portal.get("argus_components")
        if data is None:
            data = self.argus("components")
        row = component(data, "component", self.target)
        if row["source"] != "heartbeat":
            raise ValueError("expected heartbeat observation")
        return row["status"]

    def metric_sample(self, name, since, until=None):
        params = dict(component=self.target, name=name, since=self.timestamp_bound(since, "000000"))
        if until is not None:
            params["until"] = self.timestamp_bound(until, "999999")
        data = self.argus("metrics?" + urlencode(params))
        if (data["component"] != self.target or data["name"] != name
                or data["complete"] is not True or type(data["samples"]) is not int
                or data["samples"] <= 0 or any(
                    type(data[key]) not in (float, int) or not math.isfinite(data[key])
                    for key in ("min", "max", "last")
                )):
            raise ValueError("metric sample unavailable")
        timestamp = datetime.fromisoformat(data["last_ts"])
        if timestamp.tzinfo is None:
            raise ValueError("metric timestamp is missing timezone")
        return timestamp, data

    def fault_evidence(self, now):
        beat, _ = self.metric_sample("heartbeat_ping", now - 3600)
        metric, summary = self.metric_sample(self.metric, now - 5)
        return dict(heartbeat=f"argus:{self.target}:{beat.isoformat()}",
                    metric=f"argus:{self.metric}:{metric.isoformat()}",
                    values=dict(heartbeat_at=int(beat.timestamp()), metric_at=int(metric.timestamp()),
                                heartbeat_dead=self.health() == "dead", metric_raised=summary["last"] > 0))

    def component_state(self):
        status, data = self.orchestra("components")
        if status != 200:
            raise ValueError("Orchestra component query failed")
        row = component(data, "name", self.target)
        if type(row["restarts"]) is not int or row["restarts"] < 0:
            raise ValueError("invalid restart count")
        return row

    def prepare_workflow(self):
        expected = dict(workflow_id=WORKFLOW, steps=[dict(
            step_id="restart", target=dict(type="process", name=self.target, operation="restart"),
            retry=dict(max_retries=0),
        )])
        status, definition = self.orchestra("workflows/" + WORKFLOW)
        if status == 404:
            status, definition = self.orchestra("workflows", expected)
            if status not in (201, 409):
                raise ValueError("workflow registration failed")
            status, definition = self.orchestra("workflows/" + WORKFLOW)
        if status != 200 or definition != expected:
            raise ValueError("registered workflow does not match the approved operation")

    def submit(self, run_id):
        status, data = self.orchestra("runs", dict(workflow_id=WORKFLOW, run_id=run_id))
        if not ((status == 201 and data.get("run_id") == run_id)
                or (status == 409 and data.get("error") == "duplicate_run_id")):
            raise ValueError("Orchestra did not acknowledge the run")

    def lookup(self, run_id):
        status, data = self.orchestra("runs/" + run_id)
        if status == 404 and data.get("error") == "run_not_found":
            return "missing"
        if status != 200 or data["run_id"] != run_id:
            return "unknown"
        return data["state"]

    @staticmethod
    def timestamp_bound(second, fraction):
        stamp = datetime.fromtimestamp(second, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        return f"{stamp}.{fraction}Z"

    def recovery_samples(self, clock, completed, window, expiry):
        if clock() - completed <= window:
            return []
        health = self.health()
        # Query whole, closed second buckets so the stability check does not depend on
        # the cadence or latency of the operator's execute invocations.
        end = clock() - 1
        samples = []
        for at in range(end - window + 1, end + 1):
            if clock() >= expiry:
                break
            beat, heartbeat = self.metric_sample("heartbeat_ping", at, at)
            metric, indicator = self.metric_sample(self.metric, at, at)
            impact_at, impact = self.metric_sample(self.impact, at, at)
            if any(int(stamp.timestamp()) != at for stamp in (beat, metric, impact_at)):
                raise ValueError("Argus returned a sample outside the requested second")
            observation = dict(
                at=at, ref=f"argus:{self.target}:{beat.isoformat()}:{metric.isoformat()}:{impact_at.isoformat()}",
                indicator_recovered=indicator["min"] == indicator["max"] == 0,
                user_healthy=health == "healthy" and heartbeat["min"] > 0,
                impact_ok=impact["min"] == impact["max"] == 0,
            )
            samples.append(observation)
            if not all(observation[key] for key in ("indicator_recovered", "user_healthy", "impact_ok")):
                break
        return samples

    def beacon_status(self):
        path = self.config.get("beacon")
        if path is None:
            return None
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            output = subprocess.run(
                [Path(path).resolve(), "status"], check=True, capture_output=True, timeout=5,
                env={**{key: value for key, value in os.environ.items() if key.startswith("BEACON_")},
                     "BEACON_UTC_LOWER": now, "BEACON_UTC_UPPER": now},
            )
            data = json.loads(output.stdout)
            if data["schema_version"] != "v1":
                raise ValueError("unknown Beacon schema")
            fields = ("active_indicators", "pending_verification", "rejected_indicators", "revoked_indicators")
            if any(type(data[key]) is not int or data[key] < 0 for key in fields):
                raise ValueError("invalid Beacon counts")
            return {key: data[key] for key in fields}
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            return {"status": "unavailable"}
