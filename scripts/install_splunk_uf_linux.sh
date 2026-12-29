#!/usr/bin/env bash
# Installs the Splunk Universal Forwarder on the Kali VM as a dedicated NON-ROOT user and applies the lab config.
# Usage: sudo SPLUNK_UF_PASSWORD='<8+ chars>' ./install_splunk_uf_linux.sh /path/splunkforwarder-10.6.2.5-...-linux-amd64.deb
# Run it AFTER the containers are up (so the Docker log ACL can be applied) - or re-run the ACL block later.
set -euo pipefail
DEB="${1:?usage: $0 /path/to/splunkforwarder.deb}"
: "${SPLUNK_UF_PASSWORD:?export SPLUNK_UF_PASSWORD first (do not commit it)}"
UF_USER=splunkfwd
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF="$HERE/../splunk/forwarders/linux"

# auth.log does not exist on current Kali unless rsyslog is installed
[ -f /var/log/auth.log ] || { apt-get install -y rsyslog && systemctl enable --now rsyslog; }
apt-get install -y acl >/dev/null

id "$UF_USER" >/dev/null 2>&1 || useradd --system --shell /bin/bash --no-create-home "$UF_USER"
usermod -aG adm "$UF_USER"
dpkg -i "$DEB"
install -d /opt/splunkforwarder/etc/system/local /opt/splunkforwarder/etc/apps/siem_uf/local
printf '[user_info]\nUSERNAME = admin\nPASSWORD = %s\n' "$SPLUNK_UF_PASSWORD" > /opt/splunkforwarder/etc/system/local/user-seed.conf
chmod 600 /opt/splunkforwarder/etc/system/local/user-seed.conf
cp "$CONF/inputs.conf" "$CONF/outputs.conf" /opt/splunkforwarder/etc/apps/siem_uf/local/
chown -R "$UF_USER:$UF_USER" /opt/splunkforwarder

# Docker keeps container logs root-only: grant read access to the forwarder user (default ACL covers new containers)
if [ -d /var/lib/docker/containers ]; then
  setfacl -m "u:$UF_USER:x" /var/lib/docker
  setfacl -R -m "u:$UF_USER:rX" /var/lib/docker/containers
  setfacl -R -d -m "u:$UF_USER:rX" /var/lib/docker/containers
fi

runuser -u "$UF_USER" -- /opt/splunkforwarder/bin/splunk start --accept-license --answer-yes --no-prompt
runuser -u "$UF_USER" -- /opt/splunkforwarder/bin/splunk stop
/opt/splunkforwarder/bin/splunk enable boot-start -user "$UF_USER" -systemd-managed 1 --accept-license --answer-yes --no-prompt
systemctl start SplunkForwarder
echo "Check on the indexer:  index=siem_* host=$(hostname) | stats count by index, sourcetype"
