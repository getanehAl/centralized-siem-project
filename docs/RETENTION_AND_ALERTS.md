# Retention Strategy, Custom Dashboards, and Alerting Guide

## 1. Architecture Diagram

![Centralized Logging SIEM Architecture](architecture.svg)

---

## 2. Log Retention Configuration and Hot / Warm / Cold Storage Strategy

### Splunk Index Retention Parameters (`splunk/siem_lab/default/indexes.conf`)

| Setting | Purpose | Usage in `siem_lab` |
| :--- | :--- | :--- |
| `homePath` | Path for **Hot** and **Warm** buckets | `volume:tier_hotwarm/<index>/db` (`maxVolumeDataSizeMB = 30000`) |
| `coldPath` | Path for **Cold** buckets rolled from Warm | `volume:tier_cold/<index>/colddb` (`maxVolumeDataSizeMB = 60000`) |
| `thawedPath` | Path for restored archived buckets | `$SPLUNK_DB/<index>/thaweddb` |
| `maxHotSpanSecs` | Max event-time span of a hot bucket | `86400` (1 day per bucket for lab roll visibility) |
| `maxWarmDBCount` | Max Warm buckets before oldest rolls to Cold | `3` (tuned to demonstrate Warm-to-Cold movement) |
| `maxTotalDataSizeMB` | Max total index size (MB) across buckets | `20000` per index (`siem_app`, `siem_os`, `siem_identity`) |
| `frozenTimePeriodInSecs` | Max age (seconds) before rolling to **Frozen** | `7776000` (90d `siem_app`), `15552000` (180d `siem_os`), `31536000` (365d `siem_identity`) |

### Hot / Warm / Cold / Frozen Lifecycle

- **Hot:** Active writes (`maxHotBuckets = 3`, `maxHotSpanSecs = 86400`) on `volume:tier_hotwarm` for immediate ingestion and recent searches.
- **Warm:** Closed read-only buckets on `volume:tier_hotwarm` used for frequent investigations, dashboards, and alerts until `maxWarmDBCount` or volume thresholds trigger roll to Cold.
- **Cold:** Older buckets moved to `volume:tier_cold` (`<index>/colddb`) for capacity-tier retention and historical searches.
- **Frozen:** Buckets exceeding `frozenTimePeriodInSecs` or evicted when `maxTotalDataSizeMB` or volume size limits (`maxVolumeDataSizeMB`) are reached are expired/deleted (or archived offline if `coldToFrozenDir` is configured).

---

## 3. Custom Dashboard Configuration (`splunk/siem_lab/default/data/ui/views/`)

- **`siem_soc_overview.xml`:** Central overview across sources, top sourcetypes, auth/web signals, and alert activity.
- **Source Dashboards:** `siem_webserver.xml`, `siem_dvwa_webapp.xml`, `siem_linux_os.xml`, `siem_windows_ad.xml`, `siem_containers.xml`, `siem_aws_cloudtrail.xml`, and `siem_saas_github.xml`.
- **Customization:** Update SPL queries, default time ranges, or XML panels in `splunk/siem_lab/default/data/ui/views/*.xml` and refresh Splunk views.

---

## 4. Alert Configuration (`splunk/siem_lab/default/savedsearches.conf`)

- Scheduled searches in `splunk/siem_lab/default/savedsearches.conf` use `cron_schedule`, `dispatch.earliest_time` / `dispatch.latest_time`, and `counttype` / `quantity` thresholds to detect suspicious activity across logs (such as Windows failed logins `4625`, web/DVWA attacks or HTTP errors, container/Linux anomalies, and cloud/GitHub audit events).