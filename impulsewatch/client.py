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

__version__ = "1.3.0"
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
            "User-Agent": f"impulsewatch-python-sdk/{__version__}",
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
        status: Union[str, int] = "ok",
        duration_ms: Optional[int] = None,
        message: Optional[str] = None,
    ) -> Dict[str, Any]:
        safe_token = _safe_segment(token, "heartbeat token")
        raw_status = str(status if status is not None else "ok").strip().lower()
        suffix = ""
        if raw_status in ("fail", "start", "log"):
            suffix = f"/{raw_status}"
        elif raw_status.isdigit():
            code = int(raw_status)
            if 1 <= code <= 255:
                suffix = f"/{code}"
        params: Dict[str, str] = {}
        if duration_ms is not None:
            params["duration_ms"] = str(max(0, int(duration_ms)))
        qs = urllib.parse.urlencode(params)
        url = f"{self.heartbeat_base_url}/ping/{safe_token}{suffix}" + (f"?{qs}" if qs else "")
        headers = {"User-Agent": f"impulsewatch-python-sdk/{__version__}"}
        data = b""
        if message:
            headers["Content-Type"] = "text/plain; charset=utf-8"
            data = str(message)[:200].encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers=headers,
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

    def list_locations(self) -> Any:
        return self.request("GET", "/v1/locations")

    def list_monitors(self) -> Any:
        return self.request("GET", "/v1/monitors")

    def get_monitor(self, monitor_id: str) -> Any:
        return self.request("GET", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}")

    def create_monitor(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/monitors", payload)

    def update_monitor(self, monitor_id: str, payload: Dict[str, Any]) -> Any:
        return self.request("PATCH", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}", payload)

    def delete_monitor(self, monitor_id: str) -> Any:
        return self.request("DELETE", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}")

    def pause_monitor(self, monitor_id: str) -> Any:
        return self.request("POST", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/pause", {})

    def resume_monitor(self, monitor_id: str) -> Any:
        return self.request("POST", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/resume", {})

    def test_monitor(self, monitor_id: str) -> Any:
        return self.request("POST", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/test", {})

    def get_monitor_metrics(self, monitor_id: str, range_window: str = "24h") -> Any:
        return self.request(
            "GET",
            f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/metrics?range={urllib.parse.quote(range_window)}",
        )

    def get_monitor_sla(self, monitor_id: str) -> Any:
        return self.request("GET", f"/v1/monitors/{_safe_segment(monitor_id, 'monitor_id')}/sla")

    def list_incidents(self, limit: int = 25) -> Any:
        clamped = max(1, min(200, int(limit)))
        return self.request("GET", f"/v1/incidents?limit={clamped}")

    def diagnose_incident(self, incident_id: str) -> Any:
        return self.request(
            "GET", f"/v1/incidents/{_safe_segment(incident_id, 'incident_id')}/diagnose"
        )

    def acknowledge_incident(self, incident_id: str, note: str = "") -> Any:
        body = {"note": note} if note else {}
        return self.request(
            "POST", f"/v1/incidents/{_safe_segment(incident_id, 'incident_id')}/acknowledge", body
        )

    def list_alert_channels(self) -> Any:
        return self.request("GET", "/v1/alert-channels")

    def list_escalation_policies(self) -> Any:
        return self.request("GET", "/v1/escalation-policies")

    def list_scheduled_reports(self) -> Any:
        return self.request("GET", "/v1/scheduled-reports")

    def list_status_pages(self) -> Any:
        return self.request("GET", "/v1/status-pages")

    def list_maintenance_windows(self) -> Any:
        return self.request("GET", "/v1/maintenance-windows")

    def create_maintenance_window(
        self,
        name: Optional[str] = None,
        starts_at: str = "",
        ends_at: str = "",
        monitor_ids: Optional[List[str]] = None,
        message: str = "",
        *,
        title: Optional[str] = None,
    ) -> Any:
        resolved_name = (name if name is not None else (title or "")).strip()
        payload: Dict[str, Any] = {
            "name": resolved_name,
            "starts_at": starts_at,
            "ends_at": ends_at,
            "monitor_ids": monitor_ids or [],
        }
        if message:
            payload["message"] = message
        return self.request("POST", "/v1/maintenance-windows", payload)

    def delete_maintenance_window(self, window_id: str) -> Any:
        return self.request(
            "DELETE", f"/v1/maintenance-windows/{_safe_segment(window_id, 'window_id')}"
        )

    def list_audit_logs(
        self,
        limit: int = 50,
        category: str = "",
        q: str = "",
        action: str = "",
    ) -> Any:
        params: Dict[str, str] = {"limit": str(max(1, min(200, int(limit))))}
        valid_categories = {"changes", "deletions", "incidents", "access", "auth"}
        clean_cat = str(category or "").strip().lower()
        clean_q = str(q or "").strip()
        legacy_action = str(action or "").strip()
        if clean_cat:
            params["category"] = clean_cat
        elif legacy_action and legacy_action.lower() in valid_categories:
            params["category"] = legacy_action.lower()
        if clean_q:
            params["q"] = clean_q
        elif legacy_action and legacy_action.lower() not in valid_categories:
            params["q"] = legacy_action
        return self.request("GET", f"/v1/audit-log?{urllib.parse.urlencode(params)}")

    # --- AI Intelligence (Anomalies, Deploys, Root Cause Briefs & Setup Audits) ---

    def get_intelligence_status(self) -> Any:
        return self.request("GET", "/v1/intelligence/status")

    def list_anomalies(self, status: str = "open", kind: str = "", limit: int = 50) -> Any:
        params = {"status": status or "open", "limit": str(max(1, min(200, int(limit))))}
        if kind:
            params["kind"] = kind
        return self.request("GET", f"/v1/anomalies?{urllib.parse.urlencode(params)}")

    def list_briefs(
        self,
        *,
        incident_id: str = "",
        anomaly_id: str = "",
        deploy_id: str = "",
        limit: int = 25,
    ) -> Any:
        params = {"limit": str(max(1, min(100, int(limit))))}
        if incident_id:
            params["incident_id"] = incident_id
        if anomaly_id:
            params["anomaly_id"] = anomaly_id
        if deploy_id:
            params["deploy_id"] = deploy_id
        return self.request("GET", f"/v1/intelligence/briefs?{urllib.parse.urlencode(params)}")

    def analyze(self, payload: Optional[Dict[str, Any]] = None) -> Any:
        body = {"trigger_source": "sdk_python"}
        if payload:
            body.update(payload)
        return self.request("POST", "/v1/intelligence/analyze", body)

    def record_deploy(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/deploys", payload)

    def audit_setup(self, payload: Dict[str, Any]) -> Any:
        body = {"trigger_source": "sdk_python"}
        body.update(payload)
        return self.request("POST", "/v1/intelligence/audit-setup", body)

    def ask_pulse(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/intelligence/copilot", payload)

    # --- Server Monitoring Agents (Pro+) ---

    def list_agents(self) -> Any:
        return self.request("GET", "/v1/agents")

    # --- Database Monitoring (PostgreSQL, MySQL / MariaDB, Valkey / Redis) ---

    def list_databases(self) -> Any:
        return self.request("GET", "/v1/databases")

    def get_database(self, database_id: str, range: str = "24h") -> Any:
        clean_range = range if range in ("6h", "24h", "7d", "30d") else "24h"
        return self.request("GET", f"/v1/databases/{_safe_segment(database_id, 'database_id')}?range={clean_range}")

    def test_database_connection(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/databases/test", payload)

    def create_database(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/databases", payload)

    def update_database(self, database_id: str, payload: Dict[str, Any]) -> Any:
        return self.request("PATCH", f"/v1/databases/{_safe_segment(database_id, 'database_id')}", payload)

    def delete_database(self, database_id: str) -> Any:
        return self.request("DELETE", f"/v1/databases/{_safe_segment(database_id, 'database_id')}")

    def poll_database(self, database_id: str) -> Any:
        return self.request("POST", f"/v1/databases/{_safe_segment(database_id, 'database_id')}/poll", {})

    def run_database_command(self, database_id: str, payload: Dict[str, Any]) -> Any:
        return self.request("POST", f"/v1/databases/{_safe_segment(database_id, 'database_id')}/psql", payload)

    # --- Vendor Radar (75/75 Live-Verified External Dependencies) ---

    def list_vendor_catalog(self) -> Any:
        return self.request("GET", "/v1/vendor-radar/catalog")

    def list_vendor_monitors(self) -> Any:
        return self.request("GET", "/v1/vendor-radar/monitors")

    def create_vendor_monitor(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/vendor-radar/monitors", payload)

    def delete_vendor_monitor(self, vendor_monitor_id: str) -> Any:
        return self.request(
            "DELETE", f"/v1/vendor-radar/monitors/{_safe_segment(vendor_monitor_id, 'vendor_monitor_id')}"
        )

    def list_vendor_events(self, limit: int = 25) -> Any:
        clamped = max(1, min(200, int(limit)))
        return self.request("GET", f"/v1/vendor-radar/events?limit={clamped}")

    def get_vendor_suggestions(self) -> Any:
        return self.request("GET", "/v1/vendor-radar/suggestions")

    def list_vendor_early_warnings(self) -> Any:
        return self.request("GET", "/v1/vendor-radar/early-warnings")

    # --- Chrome Synthetics (Playwright Headless Chromium) ---

    def list_synthetics(self) -> Any:
        return self.request("GET", "/v1/synthetics")

    def create_synthetic(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/synthetics", payload)

    def list_synthetic_runs(self, limit: int = 25) -> Any:
        clamped = max(1, min(100, int(limit)))
        return self.request("GET", f"/v1/synthetics/runs?limit={clamped}")

    def trigger_synthetic_run(self, synthetic_id: str) -> Any:
        return self.request(
            "POST", f"/v1/synthetics/{_safe_segment(synthetic_id, 'synthetic_id')}/run", {}
        )

    # --- Cookie-Free Real User Monitoring (RUM) ---

    def list_rum_sites(self) -> Any:
        return self.request("GET", "/v1/rum/sites")

    def get_rum_summary(self, site_id: str, range_window: str = "7d") -> Any:
        return self.request(
            "GET",
            f"/v1/rum/sites/{_safe_segment(site_id, 'site_id')}/summary?range={urllib.parse.quote(range_window)}",
        )

    # --- Monitor Groups ---

    def list_groups(self) -> Any:
        return self.request("GET", "/v1/groups")

    def create_group(self, payload: Dict[str, Any]) -> Any:
        return self.request("POST", "/v1/groups", payload)

    def delete_group(self, group_id: str) -> Any:
        return self.request("DELETE", f"/v1/groups/{_safe_segment(group_id, 'group_id')}")
