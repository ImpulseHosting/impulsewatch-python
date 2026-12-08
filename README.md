# impulsewatch

Official zero-dependency Python 3.9+ SDK for **ImpulseWatch** — 5-region quorum uptime monitoring, cron heartbeat decorators, maintenance windows, and signed webhook verification.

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

@watch.monitor_job(os.environ["ETL_HEARTBEAT_TOKEN"])
def sync_warehouse():
    run_daily_etl()

with watch.track_job(os.environ["BACKUP_HEARTBEAT_TOKEN"]):
    upload_snapshot()

ok = verify_webhook_signature(raw_body, headers["X-Impulse-Signature"], secret)
```

## License

MIT — Practical Objects, LLC dba Impulse Hosting.
