# Splunk SOC Lab: Windows Authentication & Brute-Force Detection

A hands-on cybersecurity lab by **Isabu Praise** (December 2026). I used Windows security events and Splunk Enterprise to investigate failed logons, write SPL detections, validate a scheduled alert, and build a SOC monitoring dashboard.

## Results

| Metric | Observed lab result |
| --- | ---: |
| Security events displayed | 579 |
| Successful logons displayed | 576 |
| Failed logons displayed | 3 |
| Matching five-minute buckets | 1 |
| Recorded alert triggers shown | 1 |

![Windows Security Dashboard](screenshots/06-soc-dashboard.png)

## Lab environment

- Windows Event Viewer and Security event logs
- Docker-hosted Splunk Enterprise
- Custom Splunk index: `windows_security`
- SPL, scheduled alerts and dashboards

## Workflow

1. Filter Windows Security events for ID 4625 (failed logon).
2. Ingest exported authentication records into the Splunk index.
3. Count failed logons by host and test five-minute buckets.
4. Save the detection as a scheduled alert: trigger when the number of results is greater than zero.
5. Visualize observed authentication activity in a dashboard.

![Windows Event Viewer showing failed logons](screenshots/01-windows-event-viewer.png)

## Detection

The lab rule flags at least three failed logons by one host in a fixed five-minute bucket.

```spl
index=windows_security Id=4625
| bin _time span=5m
| stats count AS failed_attempts by _time host
| where failed_attempts >= 3
```

![SPL threshold match](screenshots/04-five-minute-detection.png)

Three failures occurred within ten seconds in the source log, producing a qualifying five-minute bucket. The scheduled alert's trigger history shows a recorded trigger.

![Triggered Splunk alert](screenshots/05-triggered-alert.png)

## Findings and limitations

The lab validates a threshold-based potential brute-force detection; it does not confirm malicious activity or compromise. The sampled event has an interactive logon type and a loopback source address. The threshold is intentionally low for the lab; fixed buckets may miss clusters spanning their boundaries. In a production setting I would tune the threshold against baseline data, correlate by account/source, verify the scheduled search lookback and test rolling-window detection.

## Repository contents

- [Full technical report (PDF)](documentation/Splunk_SOC_Brute_Force_Detection_Report.pdf)
- [SPL detection queries](detection-queries/)
- [Evidence screenshots](screenshots/)

Host and account identifiers are masked in the included screenshots; no original security log exports are included.

## Skills demonstrated

SIEM monitoring, Windows event analysis, SPL, detection engineering, alert configuration, initial incident triage, and dashboard visualization.
