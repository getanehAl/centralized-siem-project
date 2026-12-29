# Cloud Provider and SaaS Log Sources (Live Lab Configuration)

## 1. SaaS Log Source: GitHub Events API (Live on Kali 10.1.1.100)

- **Collector Script:** `/opt/siem_collectors/collect_github_saas.py` (mirrored in `forwarders/kali/siem_collectors/collect_github_saas.py`)
- **Endpoint:** `https://api.github.com/events?per_page=20` over HTTPS
- **Schedule:** Runs every 5 minutes via cron on Kali (`10.1.1.100`), logging output to `/var/log/siem_saas/collector_cron.log`
- **Deduplication & Output:** Tracks seen event IDs in `/opt/siem_collectors/seen_ids.txt` and appends JSON lines to `/var/log/siem_saas/github_api.log`
- **Forwarding & Parsing:** Splunk Universal Forwarder (`splunkfwd`) on Kali monitors `/var/log/siem_saas/github_api.log` as `sourcetype = saas:github:api` and forwards over TCP `9997` to Splunk Enterprise on Ubuntu (`10.1.1.101`), where `splunk/siem_lab/default/props.conf` normalizes fields (`source_type`, `event_action`, `event_outcome`, `user`).

## 2. Cloud Provider Log Source: AWS CloudTrail (Kali 10.1.1.100 & Ubuntu 10.1.1.101)

- **CloudTrail Log Path on Kali:** `/var/log/siem_cloudtrail/.../*.json.gz` monitored by Kali Splunk Universal Forwarder as `sourcetype = aws:cloudtrail` and forwarded to `10.1.1.101:9997`.
- **Collector & Normalization Utility:** `collectors/cloud_audit_collector.py` supports simulated CloudTrail events (`--simulate`), local JSON/JSON.GZ exports (`--input-dir`), or optional live CloudTrail lookups (`--aws-lookup`), normalizing records into flat JSON lines with `source_type=cloud`.