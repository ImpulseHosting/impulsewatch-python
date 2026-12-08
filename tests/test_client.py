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


if __name__ == "__main__":
    unittest.main()
