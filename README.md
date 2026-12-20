# impulsewatch

Official zero-dependency Python 3.9+ SDK for **ImpulseWatch** — 5-region quorum uptime monitoring, cron heartbeat decorators, maintenance windows, AI Intelligence, and signed webhook verification.

Docs: https://docs.impulsewatch.io/developers/sdks

## Install

```bash
pip install impulsewatch
```

## Quick Start

```python
import os
from impulsewatch import ImpulseWatch, verify_webhook_signature

watch = ImpulseWatch()  # reads IMPULSEWATCH_API_KEY

@watch.monitor_job(os.environ["ETL_HEARTBEAT_TOKEN"], report_failure=True)
def sync_warehouse():
    run_daily_etl()

with watch.track_job(os.environ["BACKUP_HEARTBEAT_TOKEN"]):
    upload_snapshot()

ok = verify_webhook_signature(raw_body, headers["X-Impulse-Signature"], secret)
```

## AI Intelligence Methods (6)

- `watch.get_intelligence_status()` — Inspect AI trial/monthly allowances and AI Data Terms status
- `watch.list_anomalies(status="open", kind="", limit=50)` — List Stage 1 anomalies & TLS/DNS/header drifts
- `watch.list_briefs(incident_id="", anomaly_id="", deploy_id="", limit=25)` — Retrieve AI root cause briefs & setup audits
- `watch.analyze({"incident_id": ...})` — Trigger AI root cause & deploy regression analysis
- `watch.record_deploy({"service": ..., "commit_sha": ...})` — Record a release marker
- `watch.audit_setup({"config_kind": "nginx", "filename": "nginx.conf", "content": ...})` — Audit config snippets against live telemetry

## License

MIT — Practical Objects, LLC dba Impulse Hosting.
