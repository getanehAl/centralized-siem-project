# Centralized Logging SIEM

End-to-end multi-host SIEM implementation built on **Splunk Enterprise** (self-hosted, HTTPS/TLS) ingesting telemetry from **8 distinct log sources** across Linux, Windows Server Active Directory, Apache/DVWA web applications, a containerized Nginx web service on Kali, AWS CloudTrail, and GitHub SaaS audit APIs.

## Architecture Overview

```text
+-------------------------------------------------------------------------+
|                        CLOUD & SAAS TELEMETRY                           |
|  - AWS CloudTrail (S3 / Sim) --> collectors/cloud_audit_collector.py    |
|  - GitHub REST API           --> collectors/saas_api_collector.py &     |
|                                  forwarders/kali/siem_collectors/       |
+------------------------------------+------------------------------------+
                                     | (HTTPS / REST / S3)
                                     v
+-------------------------------------------------------------------------+
|               CLIENT / FORWARDER HOSTS (TELEMETRY SOURCES)              |
|                                                                         |
|  [Ubuntu VM - 10.1.1.101]           [Kali Linux VM - 10.1.1.100]        |
|  - Apache JSON & Error logs         - Splunk Universal Forwarder        |
|  - DVWA app logger (PHP)            - siem_web_container (nginx:alpine) |
|  - Linux host telemetry               127.0.0.1:8081 -> /var/log/     |
|                                       siem_containers/nginx/*.log     |
|                                       (sourcetype: container:nginx)   |
|                                     - GitHub SaaS collector script      |
|                                     - Ansible control node              |
|                                                                         |
|  [Windows Server 2019 DC - 10.1.1.102]                                  |
|  - Active Directory Domain Controller (AD & Windows Event Logs via UF)   |
+-------------------+------------------------------------+----------------+
                    | (Splunk S2S / Forwarder TCP 9997)  |
                    v                                    v
+-------------------------------------------------------------------------+
|          CENTRAL LOGGING SYSTEM: SPLUNK ENTERPRISE (10.1.1.101)         |
|                                                                         |
|  - Indexes & Ingestion : splunk/siem_lab/default/indexes.conf,          |
|                            inputs.conf                                  |
|  - Parsing & Detections: props.conf, transforms.conf, macros.conf,      |
|                            savedsearches.conf, authorize.conf           |
|  - Dashboards & Nav    : 8 XML views + default.xml navigation           |
+-------------------------------------------------------------------------+
```

## Lab Topology

| Machine | IP Address | Role |
| :--- | :--- | :--- |
| **Windows Host (VMware Workstation Pro)** | VMnet1 Host | Management workstation & browser access (no agents installed) |
| **Ubuntu VM** | `10.1.1.101` | Central **Splunk Enterprise** (Indexer/Search Head, HTTPS), Apache + DVWA web server, Python cloud/SaaS collectors |
| **Kali Linux VM** | `10.1.1.100` | Linux client: **Splunk Universal Forwarder** (`splunkfwd`), `siem_web_container` (`nginx:alpine` on `127.0.0.1:8081` writing to `/var/log/siem_containers/nginx/*.log`), GitHub SaaS collector, Ansible control node |
| **Windows Server 2019 VM** | `10.1.1.102` | **Active Directory Domain Controller** + Windows Event Logs via **Splunk Universal Forwarder** |

## The 8 Log Sources

| # | Source Category | Producer & Repository Path | Splunk Dashboard |
| :--- | :--- | :--- | :--- |
| **1** | **Web Server** | Apache JSON access & error logs (`web_logging/siem-json-log.conf`) | `siem_webserver` |
| **2** | **Web Application** | DVWA instrumented with `web_logging/siem_app_logger.php` & `siem-dvwa-logging.conf` | `siem_dvwa_webapp` |
| **3** | **Linux System Logs** | Ubuntu (`10.1.1.101`) local monitors & Kali (`10.1.1.100`) Universal Forwarder (`forwarders/kali/`) | `siem_linux_os` |
| **4** | **Windows System Logs** | Windows Server 2019 Security, System & Application logs (`forwarders/windows-server/`) | `siem_windows_ad` |
| **5** | **Container Application** | `siem_web_container` (`nginx:alpine` on Kali `127.0.0.1:8081`) mounting `/var/log/siem_containers/nginx` (`sourcetype = container:nginx`), plus `containers/` stack | `siem_containers` |
| **6** | **Cloud Provider** | `collectors/cloud_audit_collector.py` (AWS CloudTrail format: live S3, file import, or simulation) | `siem_aws_cloudtrail` |
| **7** | **Directory Service** | Windows Server 2019 Active Directory events (`scripts/windows/`, `forwarders/windows-server/`) | `siem_windows_ad` |
| **8** | **SaaS Audit Log API** | `collectors/saas_api_collector.py` & `forwarders/kali/siem_collectors/collect_github_saas.py` (GitHub REST API) | `siem_saas_github` |

## Repository Structure

```text
.
├── ansible/                  # Configuration management playbook (site.yml) & roles
├── collectors/               # Python collectors for AWS CloudTrail & SaaS audit APIs
├── containers/               # Container app configs & compose definitions
├── docs/                     # Architecture, setup, dashboard, and hardening guides
├── forwarders/
│   ├── kali/                 # Kali Splunk UF configs (siem_uf) & GitHub collector
│   └── windows-server/       # Windows Server UF configs (system_local & apps/siem_uf)
├── scripts/
│   ├── install_splunk_uf_linux.sh
│   └── windows/              # Windows Server AD promotion, auditing & UF deployment scripts
├── splunk/
│   └── siem_lab/             # Splunk app: indexes, props, transforms, savedsearches, RBAC & 8 dashboards
├── tests/                    # Offline unit/validation tests (test_collectors.py, test_splunk_app.py)
└── web_logging/              # Apache JSON logging configs & DVWA PHP application logger
```

## Step-by-Step Deployment Guide

### 1. Environment Preparation
Clone the repository and create local `.env` files from the provided templates:
```bash
git clone https://git.toptal.com/screening-ops/galehegn3.git
cd galehegn3
cp .env.example .env
cp containers/.env.example containers/.env
```
Update `.env` with your Splunk receiver host (`10.1.1.101`), ports, and optional AWS/GitHub API tokens.

### 2. Central Logging Server Setup (Splunk Enterprise on `10.1.1.101`)
1. Install Splunk Enterprise on Ubuntu (`10.1.1.101`), enable HTTPS for Splunk Web, and enable S2S receiver port `9997` (see `docs/SPLUNK_SETUP_GUIDE.md`).
2. Deploy the `siem_lab` app into Splunk:
   ```bash
   sudo cp -r splunk/siem_lab /opt/splunk/etc/apps/
   sudo chown -R splunk:splunk /opt/splunk/etc/apps/siem_lab
   sudo /opt/splunk/bin/splunk restart
   ```
3. Validate configuration syntax with `btool`:
   ```bash
   sudo /opt/splunk/bin/splunk btool indexes list --app=siem_lab
   sudo /opt/splunk/bin/splunk btool props list --app=siem_lab
   ```

### 3. Client & Service Provisioning via Ansible (Linux, Web, Containers, Collectors)
From the Ansible control node (`10.1.1.100`), review `ansible/inventory.ini` and `ansible/group_vars/all.yml`, run a dry-run check, and apply `site.yml`:
```bash
cd ansible
ansible-playbook -i inventory.ini site.yml --syntax-check
ansible-playbook -i inventory.ini site.yml --check --diff
ansible-playbook -i inventory.ini site.yml
```
This configures the Linux Splunk Universal Forwarder (`splunk_uf_linux`), Apache/DVWA structured logging (`web_logging`), container services (`containers`), Python collectors (`collectors`), and host firewall rules (`firewall`).

### 4. Client Forwarder Setup: Kali (`10.1.1.100`) & Windows Server AD (`10.1.1.102`)
* **Kali Linux (`10.1.1.100`):** Run `siem_web_container` (`nginx:alpine` bound to `127.0.0.1:8081` with `/var/log/siem_containers/nginx` mounted to `/var/log/nginx`), configure `/opt/splunkforwarder/etc/apps/siem_uf/local/inputs.conf` (`monitor:///var/log/siem_containers/nginx/*.log`, `sourcetype = container:nginx`) and `outputs.conf` (pointing to `10.1.1.101:9997`), deploy `forwarders/kali/siem_collectors/collect_github_saas.py`, ensure `splunkfwd` ownership/read access, and restart `splunkforwarder`.
* **Windows Server 2019 (`10.1.1.102`):** Run the PowerShell scripts in `scripts/windows/` in order (`01_network_and_rename.ps1` -> `02_promote_dc.ps1` -> `03_ad_content_and_audit.ps1` -> `install_splunk_uf.ps1` -> `deploy_uf_config.ps1`), verify `forwarders/windows-server/` configs are applied, and run `check_forwarder.ps1` (see `docs/WINDOWS_AD_SETUP.md`).

### 5. Offline Validation & Verification
Run the offline test suite (requires no live network, Splunk instance, or PHP runtime):
```bash
python3 tests/test_collectors.py
python3 tests/test_splunk_app.py
```
Log into Splunk Web (`https://10.1.1.101:8000`) and open the **SIEM Lab** app (`siem_soc_overview` and the source dashboards) to confirm ingestion across all 8 sources.

## Documentation Index

* **Splunk Install, HTTPS, Firewall & Forwarders:** `docs/SPLUNK_SETUP_GUIDE.md`
* **Web Server & DVWA Application Logging:** `docs/WEB_SOURCES_GUIDE.md`
* **Dashboards, Panels & Alert Rules:** `docs/DASHBOARD_GUIDE.md`
* **Windows Server & Active Directory Setup:** `docs/WINDOWS_AD_SETUP.md`
* **Cloud & SaaS Collectors (Live & Simulated):** `docs/CLOUD_AND_SAAS_SOURCES.md`
* **Security Design, RBAC & Known Gaps:** `docs/SECURITY_HARDENING.md`
* **Offline Lab Networking & Package Staging:** `docs/LAB_NETWORK_AND_PACKAGES.md`
* **Architectural Design Decisions:** `docs/DESIGN_DECISIONS.md`

## Security Notes

* **Zero Secrets in Version Control:** `.env.example` and `containers/.env.example` contain placeholders only; `.gitignore` excludes `.env`, `seen_ids.txt`, private keys (`.pem`, `.key`), and local runtime state.
* **Isolated Lab Scope:** DVWA and any attack simulation scripts (`scripts/windows/generate_ad_activity.ps1`) are strictly confined to the host-only VMware network (`10.1.1.0/24`).
## Architecture Diagram and Compliance Documentation

- **Visual Architecture Diagram:** [docs/architecture.svg](docs/architecture.svg)
- **Hot/Warm/Cold Retention, Custom Dashboards and Alerts Guide:** [docs/RETENTION_AND_ALERTS.md](docs/RETENTION_AND_ALERTS.md)

## Live SaaS and Cloud Telemetry Pipeline

- **GitHub SaaS API (Live on Kali 10.1.1.100):** Polled every 5 minutes by `/opt/siem_collectors/collect_github_saas.py` from `https://api.github.com/events`, deduplicated via `/opt/siem_collectors/seen_ids.txt`, written to `/var/log/siem_saas/github_api.log`, and forwarded via Splunk Universal Forwarder (`splunkfwd`) over TCP `9997` to Ubuntu (`10.1.1.101`) with `sourcetype = saas:github:api`.
- **AWS CloudTrail (Cloud Provider):** Monitored from `/var/log/siem_cloudtrail/.../*.json.gz` (`sourcetype = aws:cloudtrail`) via Kali Universal Forwarder and supported by `collectors/cloud_audit_collector.py` for simulated or exported CloudTrail JSON ingestion.
