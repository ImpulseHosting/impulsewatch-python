# impulsewatch

Official zero-dependency Python 3.9+ SDK (`v1.3.0`) for **[ImpulseWatch](https://impulsewatch.io)** — full-platform parity covering **5-region quorum uptime & probe locations**, **PostgreSQL/MySQL/Valkey database monitoring**, **Playwright Chrome synthetics**, **0-credit Live SRE Incident Diagnosis**, **75-vendor Vendor Radar**, **cookie-free RUM**, **Status Pages v2**, **Monitor Groups**, cron heartbeat decorators (`@watch.monitor_job`, `track_job`), maintenance windows, Pulse & AI Intelligence, and signed webhook verification with **zero per-seat tax**.

**Links:** [Homepage](https://impulsewatch.io) · [Pricing](https://impulsewatch.io/pricing) · [Docs](https://docs.impulsewatch.io) ([SDK Reference](https://docs.impulsewatch.io/developers/sdks)) · [llms.txt](https://impulsewatch.io/llms.txt)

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
- `watch.ask_pulse({"message": ..., "cache_key": ..., "ephemeral": True})` — Query ImpulseWatch Pulse with optional fingerprint caching

## Database Monitoring Methods (8) & Server Agents

- `watch.list_databases()` — List monitored PostgreSQL, MySQL/MariaDB, and Valkey/Redis databases, quota, and collector IPs
- `watch.get_database(database_id, range="24h")` — Fetch telemetry snapshot, applied optimizations, dismissed/resurfaced slow queries, and trends
- `watch.test_database_connection({"engine": "postgres", "dsn": ...})` — Validate TLS connectivity before saving
- `watch.create_database({"name": ..., "engine": "postgres", "dsn": ..., "alert_preset": "intermediate"})` — Create a Remote TLS or Agent-Push database monitor
- `watch.update_database(database_id, {"alert_preset": "full"})` — Update Warning vs Critical rules, applied optimizations, or dismissed queries
- `watch.poll_database(database_id)` — Trigger an immediate live snapshot poll
- `watch.run_database_command(database_id, {"command": "\\di", "read_only": True})` — Run zero-PII diagnostics or Admin maintenance commands
- `watch.delete_database(database_id)` — Remove a monitored database
- `watch.list_agents()` — List Linux Server Monitoring Agents and Pro+ quota state

## License

MIT — Practical Objects, LLC dba Impulse Hosting.
