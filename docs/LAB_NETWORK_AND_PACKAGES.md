# Lab network and how software reaches the VMs (no direct internet)

| VM | Address | Internet | Role |
|---|---|---|---|
| Ubuntu `victim` | 10.1.1.101 | none | Splunk, Apache + DVWA, collectors |
| Kali | 10.1.1.100 | **temporary** (a second NAT adapter, removed when finished) | Linux client: Docker containers, Splunk Universal Forwarder, Ansible control node, attack simulator |
| Windows Server 2019 | 10.1.1.102 | none | Active Directory + Windows logs |
All three sit on VMnet1 (host-only, 10.1.1.0/24). Never use bridged networking: the attack simulation must not reach the company network.

## What needs the internet, and where it is fetched
| Item | Fetched on | How it gets to its VM |
|---|---|---|
| Splunk `.deb` / forwarder `.deb` / `.msi` | Windows host (browser) | drag and drop or shared folder |
| Docker, Docker Compose, rsyslog, acl, Ansible | Kali (apt) | installed directly on Kali |
| Container images (Python base image) | Kali (`docker pull` through its NAT adapter) | the containers run on Kali |
| Apache, PHP, MySQL, DVWA | already installed on Ubuntu | nothing needed |
| Ubuntu `php-mysql` / `acl` (only if missing) | Kali: `apt-get download <pkg>` | `scp` to Ubuntu, `sudo dpkg -i` |

## Steps
1. Add a NAT network adapter to the Kali VM (Settings, Add, Network Adapter, NAT) only while installing. Keep VMnet1 as the lab adapter.
2. On Kali: `sudo apt update && sudo apt install -y docker.io ansible sshpass rsyslog acl` (compose plugin name differs: `docker-compose-v2` or `docker-compose`).
3. When everything is installed, **remove the NAT adapter** and confirm with `ping -c1 8.8.8.8` (must fail).
4. Run Ansible from Kali: `cd ansible && ansible-playbook -k -K site.yml`. The Ubuntu VM only needs SSH (`systemctl is-active ssh`).

If Ubuntu ever needs a package: download it on Kali (`apt-get download`), copy with `scp`, install with `dpkg -i`. No proxy is needed.