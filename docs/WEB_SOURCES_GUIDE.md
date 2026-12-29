# Web server + web application sources (existing Apache and DVWA)

The VM already runs Apache, PHP, a database and DVWA (`https://victim.local/DVWA/`). Nothing is reinstalled. Two additions:

| Source | What produces it | File | Splunk sourcetype |
|---|---|---|---|
| webserver | Apache JSON access log (every vhost that adds the `siem_json` CustomLog) | `/var/log/apache2/victim_access_json.log` | `siem:apache:json` |
| webserver | Apache error log | `/var/log/apache2/error.log` | `siem:apache:error` |
| webapp | `siem_app_logger.php` (auto_prepend_file, DVWA code untouched) | `/var/log/dvwa/app.log` | `siem:webapp:json` |

Why both: the access log sees every request to every site on the server but not POST bodies; the application logger knows who logged in,
whether it worked, which vulnerable module was used and whether a parameter looked like an attack. It never logs passwords or tokens.

## Manual steps
```bash
# 1. logger + log file
sudo install -d /opt/siem-project/php
sudo install -m 0644 ~/siem/web_logging/siem_app_logger.php /opt/siem-project/php/
php -l /opt/siem-project/php/siem_app_logger.php                      # "No syntax errors detected"
sudo install -d -m 0750 -o www-data -g adm /var/log/dvwa
sudo install -m 0640 -o www-data -g adm /dev/null /var/log/dvwa/app.log

# 2. Apache snippets
sudo cp ~/siem/web_logging/siem-json-log.conf ~/siem/web_logging/siem-dvwa-logging.conf /etc/apache2/conf-available/
sudo a2enconf siem-json-log siem-dvwa-logging

# 3. add the JSON access log to the HTTPS vhost (find it with: sudo apache2ctl -S)
#    in the victim.local block (right after the ServerName victim.local line) add:   CustomLog \${APACHE_LOG_DIR}/victim_access_json.log siem_json
sudo apache2ctl configtest && sudo systemctl reload apache2