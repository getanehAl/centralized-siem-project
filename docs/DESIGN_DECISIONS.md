# Design decisions: what was chosen, why, and what changes in production

## Platform
| Decision | Alternatives considered | Why | Trade-off / production change |
|---|---|---|---|
| **Splunk Enterprise, self-hosted single node (60-day trial)** | Wazuh (open-source SIEM/XDR), Elastic stack, Splunk Cloud trial (14 days) | Native hot/warm/cold storage (`indexes.conf`) matches the brief; timestamps come from events, so historical data for "queries over time" is simple; saved-search alerts and dashboards are built in; installs from one downloaded file (VMs have no internet); lighter on a 16 GB laptop than Wazuh's three components | No built-in security detections (we wrote our own searches); trial license expires; production: clustered indexers, Splunk Enterprise Security or a detection-as-code pipeline |
| No high availability | Indexer cluster | Brief says HA is not required | Production: 3+ indexers, search head cluster, replication factor, SmartStore for object-storage cold tier |

## Collection and data design
| Decision | Why | Trade-off / production change |
|---|---|---|
| **Direct monitors on the Splunk host, Universal Forwarders on remote clients (Kali, Windows Server)** | Local files need no agent; remote machines show real client deployment with config in git (`splunk/forwarders`, scripts, Ansible role) | Forwarder-to-indexer traffic is not TLS yet; production: TLS with certificates, deployment server to manage forwarder config |
| **Three indexes by log family**: `siem_app` (web server, web app, containers; 90 days), `siem_os` (Linux, Windows; 180 days), `siem_identity` (directory, cloud, SaaS; 365 days) | Different retention and access per sensitivity; smaller searches; clear retention story | More indexes = more config; production adds a restricted index for audit/admin logs |
| **Structured JSON at the source** (Apache LogFormat, DVWA logger, collectors) | Fields are parsed reliably with `KV_MODE=json`; no fragile regex for the main sources | Regex is still needed for sshd, Windows text events and the container app (all covered by tests) |
| **Index routing on the indexer, filtering on the forwarder** (Windows events forced into `siem_os`; Security log blacklists; ID whitelists for System/Application) | The server decides where data lands, so a forwarder installed with defaults cannot send data to the wrong index; filtering at the source saves network and license volume | Dropping events loses forensic detail: the filter lists are documented and easy to widen |
| **Common fields** (`source_type, event_action, event_outcome, user, srcip`) via calculated fields | One search or alert works across sources (for example failed logins from one IP across web app, SSH, Windows, cloud, SaaS) | Splunk's CIM data models would be the standard in production |
| **Web app = DVWA with a non-invasive logger** (`auto_prepend_file`) | A known PHP/MySQL stack that already runs; DVWA's code is untouched; the logger sees POST data (login result, attack payloads) that the web server log cannot; produces realistic attack events | DVWA is intentionally vulnerable: lab network only. Production apps would log natively |
| **Containers on the Kali client** (demo app, Docker json-file logs shipped by the forwarder) | Keeps the SIEM VM light; shows containers as a log source on a separate host; images are pulled directly because Kali has the temporary internet connection | Docker's own `splunk` logging driver to HEC avoids reading log files as an alternative |
| **Directory = Active Directory (Windows view)** | Covers directory logons, account/group changes, and directory object modifications via `WinEventLog` | AD needs advanced audit policy (script provided) |
| **Cloud = CloudTrail-format events; SaaS = GitHub events collector** | Same collector pattern as production (cursor, deduplication/retry, normalization); real services need only config/credential changes | Production: Splunk Add-on for AWS (S3/SQS) and vendor add-ons |

## Retention
`indexes.conf` defines two volumes (hot/warm on `tier_hotwarm`, cold on `tier_cold`) and per-index `frozenTimePeriodInSecs`
(90/180/365 days), `maxWarmDBCount` (demo-tuned to 3 so cold buckets appear), `maxHotSpanSecs` and optional `coldToFrozenDir` (archive instead of delete).
Point `tier_cold` at a second virtual disk to make the tiers physical. Verify with the report *SIEM - REPORT - Retention: bucket states by index*.

## Security by design
HTTPS-only Splunk Web; Splunk and forwarders run as dedicated non-root users; host firewall allows only the lab subnet; HEC on TLS with a random token (root-only file);
no secrets in git (placeholders, `.gitignore`, environment variables, `no_log` in Ansible); least-privilege database user for the SaaS API;
data minimization (static web assets and desktop noise dropped before indexing, auth logs never filtered); isolated host-only network.
Known gaps and fixes: `docs/SECURITY_HARDENING.md`.

## Operations
- **Config management:** Ansible roles per concern, runnable per tag; manual steps are also documented so nothing depends on Ansible.
- **Tests without Splunk or PHP:** collectors (fake API with 429), every extraction regex against realistic sample lines, filter regexes, dashboard and config cross-references.
- **Laptop performance:** staggered alert schedules, no real-time searches, filtered noise, containers moved to Kali, desktop GUI off on Ubuntu.

## Future improvements
Indexer cluster and SmartStore; TLS between forwarders and indexers; RBAC and SSO with MFA; CIM mapping and Enterprise Security; SOAR response actions;
threat-intelligence lookups; Splunk Add-ons for AWS and the SaaS vendor; Docker logging driver to HEC; alert actions (email, webhook, ticket); infrastructure-as-code for forwarders (deployment server); log integrity monitoring.