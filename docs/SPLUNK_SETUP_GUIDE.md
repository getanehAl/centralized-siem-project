# Splunk Enterprise setup (Ubuntu 24.04 VM, 10.1.1.101) - step by step

Splunk Enterprise 10.6.2.5 (self-hosted trial). The package installs to `/opt/splunk` and does **not** create a service user.
Splunk 10 refuses to start as root (`--run-as-root` exists but is deprecated), so we create a dedicated `splunk` user, add it to
group `adm` (reads `/var/log`) and give it an ACL on the Docker log directory (Docker keeps container logs root-only).
This is least privilege; an alternative for containers is Docker's Splunk logging driver to HEC (see docs/IMPROVEMENTS.md).

## 0. Files you need
| Where | File |
|---|---|
| Ubuntu VM | `splunk-10.6.2.5-...-linux-amd64.deb` |
| Kali VM | `splunkforwarder-10.6.2.5-...-linux-amd64.deb` |
| Windows Server 2019 | the Universal Forwarder `.msi`. Prefer the **x64** build; the `x86` file is a 32-bit build. The Enterprise Windows `.msi` is not needed. |
Keep all versions identical (10.6.2.5). Copy files into the VMs with VMware drag-and-drop or a shared folder (VMs have no internet).

## 1. Install and start (manual path)
```bash
sudo dpkg -i ./splunk-10.6.2.5-*-linux-amd64.deb
sudo useradd --system --shell /bin/bash --no-create-home splunk
sudo usermod -aG adm splunk
sudo chown -R splunk:splunk /opt/splunk
sudo -u splunk /opt/splunk/bin/splunk start --accept-license    # asks for an admin username and password (min 8 characters)
sudo -u splunk /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
sudo systemctl start Splunkd