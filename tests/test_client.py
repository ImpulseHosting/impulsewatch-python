import io
import json
import unittest
from impulsewatch import (
    ImpulseWatch,
    ImpulseWatchError,
    sign_webhook_payload,
    verify_webhook_signature,
)


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ImpulseWatchPythonSdkTests(unittest.TestCase):
    def test_webhook_signature_roundtrip(self) -> None:
        raw = b'{"event":"incident.opened"}'
        sig = sign_webhook_payload("whsec_py_test", raw)
        self.assertTrue(sig.startswith("sha256="))
        self.assertTrue(verify_webhook_signature(raw, sig, "whsec_py_test"))
        self.assertFalse(verify_webhook_signature(raw, sig, "wrong"))

    def test_monitor_job_decorator_pings_on_success_only(self) -> None:
        seen = []

        def fake_opener(req, timeout):
            seen.append((req.get_method(), req.full_url))
            return _FakeResponse(b'{"ok":true}')

        watch = ImpulseWatch(api_key="iw_test", opener=fake_opener)

        @watch.monitor_job("hb_py_job_1")
        def nightly_backup() -> str:
            return "ok"

        self.assertEqual(nightly_backup(), "ok")
        self.assertEqual(len(seen), 1)
        self.assertIn("https://hb.impulsewatch.io/ping/hb_py_job_1", seen[0][1])

        @watch.monitor_job("hb_py_job_1")
        def failing_job() -> None:
            raise ValueError("db failed")

        with self.assertRaises(ValueError):
            failing_job()
        self.assertEqual(len(seen), 1)

    def test_api_request_sends_bearer_auth(self) -> None:
        captured = {}

        def fake_opener(req, timeout):
            captured["auth"] = req.get_header("Authorization")
            captured["url"] = req.full_url
            return _FakeResponse(json.dumps({"monitors": [{"id": "m1"}]}).encode())

        watch = ImpulseWatch(api_key="iw_py_key", opener=fake_opener)
        res = watch.list_monitors()
        self.assertEqual(res["monitors"][0]["id"], "m1")
        self.assertEqual(captured["auth"], "Bearer iw_py_key")
        self.assertEqual(captured["url"], "https://api.impulsewatch.io/v1/monitors")

    def test_missing_api_key_raises(self) -> None:
        watch = ImpulseWatch(api_key="")
        with self.assertRaises(ImpulseWatchError):
            watch.list_monitors()

    def test_intelligence_methods(self) -> None:
        calls = []

        def fake_opener(req, timeout):
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            calls.append((req.get_method(), req.full_url, body))
            return _FakeResponse(b'{"ok":true}')

        watch = ImpulseWatch(api_key="iw_py_ai", opener=fake_opener)
        watch.get_intelligence_status()
        watch.list_anomalies(status="open", kind="tls_drift", limit=15)
        watch.list_briefs(incident_id="inc_2", limit=5)
        watch.analyze({"incident_id": "inc_2"})
        watch.record_deploy({"service_name": "api", "commit_sha": "def5678"})
        watch.audit_setup({"configs": [{"name": "Dockerfile", "content": "FROM alpine"}]})

        self.assertEqual(len(calls), 6)
        self.assertEqual(calls[0][:2], ("GET", "https://api.impulsewatch.io/v1/intelligence/status"))
        self.assertIn("/v1/anomalies?", calls[1][1])
        self.assertIn("kind=tls_drift", calls[1][1])
        self.assertIn("incident_id=inc_2", calls[2][1])
        self.assertEqual(calls[3][0], "POST")
        self.assertEqual(calls[3][2]["trigger_source"], "sdk_python")
        self.assertEqual(calls[4][1], "https://api.impulsewatch.io/v1/deploys")
        self.assertEqual(calls[5][1], "https://api.impulsewatch.io/v1/intelligence/audit-setup")
        self.assertEqual(calls[5][2]["trigger_source"], "sdk_python")

    def test_heartbeat_fail_start_and_contract_endpoints(self) -> None:
        calls = []

        def fake_opener(req, timeout):
            calls.append((
                req.get_method(),
                req.full_url,
                req.get_header("Content-type"),
                req.data.decode("utf-8") if req.data else "",
            ))
            return _FakeResponse(b'{"id":"mw_1","name":"Deploy v2"}')

        watch = ImpulseWatch(api_key="iw_py_contract", opener=fake_opener)
        watch.ping_heartbeat("hb_py_1", status="fail", message="oom killed")
        watch.ping_heartbeat("hb_py_1", status="start")
        watch.create_maintenance_window(
            name="Deploy v2",
            starts_at="2026-12-20T06:00:00Z",
            ends_at="2026-12-20T06:30:00Z",
        )
        watch.create_maintenance_window(
            title="Legacy Title",
            starts_at="2026-12-20T07:00:00Z",
            ends_at="2026-12-20T07:15:00Z",
        )
        watch.list_audit_logs(limit=25, category="changes", q="monitor")
        watch.list_audit_logs(limit=10, action="monitor.created")

        self.assertEqual(calls[0][1], "https://hb.impulsewatch.io/ping/hb_py_1/fail")
        self.assertEqual(calls[0][2], "text/plain; charset=utf-8")
        self.assertEqual(calls[0][3], "oom killed")
        self.assertEqual(calls[1][1], "https://hb.impulsewatch.io/ping/hb_py_1/start")
        self.assertEqual(json.loads(calls[2][3])["name"], "Deploy v2")
        self.assertNotIn("title", json.loads(calls[2][3]))
        self.assertEqual(json.loads(calls[3][3])["name"], "Legacy Title")
        self.assertIn("/v1/audit-log?", calls[4][1])
        self.assertIn("category=changes", calls[4][1])
        self.assertIn("q=monitor", calls[4][1])
        self.assertIn("/v1/audit-log?", calls[5][1])
        self.assertIn("q=monitor.created", calls[5][1])

    def test_database_monitoring_and_pulse_methods(self):
        calls = []

        def fake_request(method, path, body=None):
            calls.append((method, path, body))
            return {"ok": True}

        client = ImpulseWatch(api_key="iw_test_db")
        client.request = fake_request

        client.list_databases()
        client.get_database("db_42", range="30d")
        client.test_database_connection({"engine": "valkey", "dsn": "rediss://default:pw@cache.example.com:6379/0"})
        client.create_database({"name": "Cache", "engine": "valkey", "alert_preset": "standard"})
        client.update_database("db_42", {"alert_preset": "intermediate"})
        client.poll_database("db_42")
        client.run_database_command("db_42", {"command": "MEMORY DOCTOR", "read_only": True})
        client.delete_database("db_42")
        client.ask_pulse({"message": "Diagnose", "cache_key": "db_diag:db_42:1", "ephemeral": True})
        client.list_agents()

        self.assertEqual(calls[0], ("GET", "/v1/databases", None))
        self.assertEqual(calls[1], ("GET", "/v1/databases/db_42?range=30d", None))
        self.assertEqual(calls[2][1], "/v1/databases/test")
        self.assertEqual(calls[3][1], "/v1/databases")
        self.assertEqual(calls[4], ("PATCH", "/v1/databases/db_42", {"alert_preset": "intermediate"}))
        self.assertEqual(calls[5], ("POST", "/v1/databases/db_42/poll", {}))
        self.assertEqual(calls[6][1], "/v1/databases/db_42/psql")
        self.assertEqual(calls[7], ("DELETE", "/v1/databases/db_42", None))
        self.assertEqual(calls[8][1], "/v1/intelligence/copilot")
        self.assertEqual(calls[9], ("GET", "/v1/agents", None))


if __name__ == "__main__":
    unittest.main()
