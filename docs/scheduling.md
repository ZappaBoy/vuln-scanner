# Scheduled scans and change detection

Run the scanner from a systemd timer or cron, persist the SQLite store, and use
`--diff` to report only what changed.

## systemd

```ini
# /etc/systemd/system/vuln-scanner.service
[Unit]
Description=vuln-scanner scheduled assessment
After=network-online.target

[Service]
Type=oneshot
User=vulnscan
WorkingDirectory=/opt/vuln-scanner
EnvironmentFile=/etc/vuln-scanner.env
ExecStart=/opt/vuln-scanner/.venv/bin/vuln-scanner \
  --targets https://app.example.com \
  --formats json markdown sarif \
  --db /var/lib/vuln-scanner/runs.db \
  --output-dir /var/lib/vuln-scanner/reports
```

```ini
# /etc/systemd/system/vuln-scanner.timer
[Unit]
Description=Nightly vuln-scanner run

[Timer]
OnCalendar=*-*-* 02:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable with `systemctl enable --now vuln-scanner.timer`.

## cron

```cron
0 2 * * * cd /opt/vuln-scanner && .venv/bin/vuln-scanner --targets https://app.example.com --formats json --db /var/lib/vuln-scanner/runs.db >> /var/log/vuln-scanner.log 2>&1
```

## Change detection

List runs, then compare the last two:

```bash
vuln-scanner --db /var/lib/vuln-scanner/runs.db --list-runs
vuln-scanner --db /var/lib/vuln-scanner/runs.db --diff RUN_OLD RUN_NEW
```

`--diff` reports new, resolved, reopened and unchanged fingerprints; it does not
claim a resolved finding is fixed. Pair it with notifications to alert only on
new critical/high findings.
