# Security design (security-first) and known gaps

## Implemented controls
| Area | Control |
|---|---|
| SIEM access | Splunk Web served over HTTPS only; strong admin password chosen at install; Splunk runs as a dedicated non-root `splunk` user (Splunk 10 refuses root); management port 8089 closed to the network |
| Ingestion | HEC listens on TLS (8088) with a random per-deployment token stored root-only (`/opt/siem-project/state/hec_token`, mode 0600), scoped to three indexes; forwarders connect to 9997 from the lab subnet only |
| Network | Host firewall: default deny inbound, allow only the lab subnet (10.1.1.0/24) to the required ports; lab VMs on an isolated host-only network (no bridged adapter); only the Kali VM has a temporary internet adapter (removed after installing) |
| Secrets | No secrets in git: `.env.example` placeholders, `.gitignore` for `.env`, keys, state, Splunk credential files; Ansible reads passwords from the environment; generated config files holding secrets are mode 0600/0640 and `no_log` in playbooks |
| Web application | Prepared statements (SQL injection), `password_hash`/`password_verify`, CSRF tokens, `HttpOnly`/`Secure`/`SameSite` session cookie, session id regeneration on login, same message for unknown user and bad password, output escaping; REMOTE_ADDR only (no spoofable headers) |
| Web server and data | Apache serves TLS (self-signed in the lab); MySQL listens on localhost only; collectors use API/config controls and the web root exposes only `logs.php` |
| Least privilege on logs | `splunk` (server) and `splunkfwd` (Kali client) are non-root, read logs through group `adm`; the forwarder gets an ACL on Docker's log directory; collectors write to a dedicated directory |
| Data minimization | Static web assets and desktop noise are dropped before indexing (`nullQueue`), authentication logs are never filtered; only relevant logs are shipped, keeping volume far below the 500 MB/day trial limit |
| Detection | Alerts for brute force, privileged changes, cloud exposure and web attacks (see ALERTS_GUIDE) |
| Retention and integrity | Index-level retention with optional archive-to-disk instead of delete; three indexes with different retention (90/180/365 days) |

## Known gaps in this lab (and what to do in production)
- Certificates are self-signed leaf certificates (`CA:FALSE`, serverAuth only, never installed in a trust store): use an internal CA, and verify TLS in the collectors (`SAAS_VERIFY_TLS=true` with a pinned CA).
- Forwarder-to-indexer traffic (9997) is not TLS-encrypted: enable `ssl` on the receiver and `useSSL` on forwarders with certificates.
- Single Splunk admin account: create role-based accounts (analyst read-only, engineer) and enable MFA/SSO.
- No central secrets manager: move tokens and passwords to Vault or a cloud secrets service.
- The demo web app intentionally has no account lockout so brute force can be demonstrated; production needs rate limiting.
- Back up and monitor the SIEM itself (integrity monitoring on `/opt/splunk/etc`, license and disk alerts).