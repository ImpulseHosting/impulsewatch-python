"""Zero-dependency Python SDK for ImpulseWatch."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterator, List, Optional, TypeVar, Union

DEFAULT_API_BASE_URL = "https://api.impulsewatch.io"
DEFAULT_HEARTBEAT_BASE_URL = "https://hb.impulsewatch.io"
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")

F = TypeVar("F", bound=Callable[..., Any])


class ImpulseWatchError(RuntimeError):
    """Raised when the ImpulseWatch API returns a non-2xx response or transport error."""

    def __init__(self, message: str, status: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body


def sign_webhook_payload(secret: str, raw_payload: Union[bytes, str]) -> str:
    """Compute an ImpulseWatch X-Impulse-Signature header (`sha256=<hex>`)."""
    if not secret:
        raise ValueError("Webhook signing secret is required.")
    payload_bytes = (
        raw_payload if isinstance(raw_payload, bytes) else str(raw_payload).encode("utf-8")
    )
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    raw_payload: Union[bytes, str], signature_header: str, secret: str
) -> bool:
    """Verify an incoming X-Impulse-Signature header in constant time."""
    if not secret or not signature_header:
        return False
    expected = sign_webhook_payload(secret, raw_payload)
    return hmac.compare_digest(expected, signature_header.strip())


def _safe_segment(value: str, label: str = "id") -> str:
    clean = str(value or "").strip()
    if not clean or not _SAFE_ID_RE.match(clean) or ".." in clean:
        raise ValueError(f"Invalid {label}")
    return urllib.parse.quote(clean, safe="")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization headers when following a cross-origin redirect (Mythos §5)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_parts = urllib.parse.urlsplit(req.full_url)
        new_parts = urllib.parse.urlsplit(new_req.full_url)
        if (old_parts.scheme.lower(), old_parts.netloc.lower()) != (
            new_parts.scheme.lower(),
            new_parts.netloc.lower(),
        ):
            new_req.remove_header("Authorization")
            new_req.remove_header("authorization")
        return new_req


_SAFE_URL_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


class ImpulseWatch:
    """ImpulseWatch REST API, Heartbeat/Cron monitor, and Maintenance Window client."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = DEFAULT_API_BASE_URL,
        heartbeat_base_url: str = DEFAULT_HEARTBEAT_BASE_URL,
        timeout: float = 15.0,
        opener: Optional[Callable[[urllib.request.Request, float], Any]] = None,
    ) -> None:
        self.api_key = (
            api_key if api_key is not None else os.environ.get("IMPULSEWATCH_API_KEY", "")
        ).strip()
        self.base_url = base_url.rstrip("/")
        self.heartbeat_base_url = heartbeat_base_url.rstrip("/")
        self.timeout = float(timeout)
        self._opener = opener

    def request(
        self, method: str, path: str, body: Optional[Dict[str, Any]] = None
    ) -> Any:
        if not self.api_key:
            raise ImpulseWatchError(
                "ImpulseWatch API key is required (pass api_key= or set IMPULSEWATCH_API_KEY)."
            )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
            "User-Agent": "impulsewatch-python-sdk/1.0.1",
        }
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method.upper()
        )
        return self._send(req)

    def _send(self, req: urllib.request.Request) -> Any:
        try:
            resp_cm = (
                self._opener(req, self.timeout)
                if self._opener is not None
                else _SAFE_URL_OPENER.open(req, timeout=self.timeout)
            )
            with resp_cm as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                if not raw:
                    return None
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return raw
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            parsed: Any = raw_err
            msg = f"ImpulseWatch API HTTP {exc.code}"
            try:
                parsed = json.loads(raw_err)
                if isinstance(parsed, dict) and (parsed.get("error") or parsed.get("message")):
                    msg = str(parsed.get("error") or parsed.get("message"))
            except json.JSONDecodeError:
                pass
            raise ImpulseWatchError(msg, status=exc.code, body=parsed) from exc

    # --- Heartbeats & Cron Monitoring ---

    def ping_heartbeat(
        self,
        token: str,
        *,
        status: str = "ok",
        duration_ms: Optional[int] = None,
        message: Optional[str] = None,
    ) -> Dict[str, Any]:
        safe_token = _safe_segment(token, "heartbeat token")
        params: Dict[str, str] = {}
        if status and status != "ok":
            params["status"] = status
        if duration_ms is not None:
            params["duration_ms"] = str(max(0, int(duration_ms)))
        if message:
            params["msg"] = str(message)[:200]
        qs = urllib.parse.urlencode(params)
        url = f"{self.heartbeat_base_url}/ping/{safe_token}" + (f"?{qs}" if qs else "")
        req = urllib.request.Request(
            url,
            data=b"",
            headers={"User-Agent": "impulsewatch-python-sdk/1.0.1"},
            method="POST",
        )
        self._send(req)
        return {"ok": True}

    @contextlib.contextmanager
    def track_job(self, token: str, *, report_failure: bool = False) -> Iterator[None]:
        """Context manager that pings a heartbeat monitor on clean completion."""
        started = time.monotonic()
        try:
            yield
        except Exception as exc:
            if report_failure:
                with contextlib.suppress(Exception):
                    self.ping_heartbeat(
                        token,
                        status="fail",
                        duration_ms=int((time.monotonic() - started) * 1000),
                        message=str(exc),
                    )
            raise
        else:
            self.ping_heartbeat(
                token,
                status="ok",
                duration_ms=int((time.monotonic() - started) * 1000),
            )

    def monitor_job(self, token: str, *, report_failure: bool = False) -> Callable[[F], F]:
        """Decorator for cron/Celery/Airflow jobs that auto-pings ImpulseWatch on success."""

        def decorator(fn: F) -> F:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                with self.track_job(token, report_failure=report_failure):
                    return fn(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        return decorator

    # --- Monitors, Incidents, Escalations, Status Pages, Maintenance ---

    def get_dashboard_overview(self, range_window: str = "7d") -> Any:
        return self.request(
            "GET", f"/v1/dashboard/overview?range={urllib.parse.quote(range_window)}"
        )

    def list_monitors(self) -> Any:
        return self.request("GET", "/v1/monitors")

    def get_monitor(self, monitor_id: str) -> Any:
        return self.request("GET", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}")

    def create_monitor(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/monitors", payload)

    def pause_monitor(self, monitor_id: str) -> Any:
        return self.request("POST", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/pause", {})

    def resume_monitor(self, monitor_id: str) -> Any:
        return self.request("POST", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/resume", {})

    def list_incidents(self, limit: int = 25) -> Any:
        clamped = max(1, min(200, int(limit)))
        return self.request("GET", f"/v1/incidents?limit={clamped}")

    def acknowledge_incident(self, incident_id: str, note: str = "") -> Any:
        body = {"note": note} if note else {}
        return self.request(
            "POST", f"/v1/incidents/{_safe_segment(incident_id, 'incident_id')}/acknowledge", body
        )

    def list_escalation_policies(self) -> Any:
        return self.request("GET", "/v1/escalation-policies")

    def list_status_pages(self) -> Any:
        return self.request("GET", "/v1/status-pages")

    def list_maintenance_windows(self) -> Any:
        return self.request("GET", "/v1/maintenance-windows")

    def create_maintenance_window(
        self,
        title: str,
        starts_at: str,
        ends_at: str,
        monitor_ids: Optional[List[str]] = None,
        message: str = "",
    ) -> Any:
        return self.request(
            "POST",
            "/v1/maintenance-windows",
            {
                "title": title,
                "starts_at": starts_at,
                "ends_at": ends_at,
                "monitor_ids": monitor_ids or [],
                "message": message,
            },
        )

    def delete_maintenance_window(self, window_id: str) -> Any:
        return self.request(
            "DELETE", f"/v1/maintenance-windows/{_safe_segment(window_id, 'window_id')}"
        )

    def list_audit_logs(self, limit: int = 50, action: str = "") -> Any:
        params = {"limit": str(max(1, min(200, int(limit))))}
        if action:
            params["action"] = action
        return self.request("GET", f"/v1/audit-logs?{urllib.parse.urlencode(params)}")
