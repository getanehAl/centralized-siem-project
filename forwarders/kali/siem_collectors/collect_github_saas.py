import json
import os
import urllib.request
from datetime import datetime, timezone

LOG_FILE = "/var/log/siem_saas/github_api.log"
STATE_FILE = "/opt/siem_collectors/seen_ids.txt"
API_URL = "https://api.github.com/events?per_page=20"

seen = set()
if os.path.exists(STATE_FILE):
    with open(STATE_FILE, "r", encoding="utf-8") as f:
        seen = set(line.strip() for line in f if line.strip())

req = urllib.request.Request(
    API_URL,
    headers={
        "User-Agent": "toptal-siem-lab-collector",
        "Accept": "application/vnd.github+json",
    },
)
with urllib.request.urlopen(req, timeout=15) as resp:
    events = json.loads(resp.read().decode("utf-8"))

written = 0
with open(LOG_FILE, "a", encoding="utf-8") as out, open(STATE_FILE, "a", encoding="utf-8") as st:
    for ev in reversed(events):
        eid = str(ev.get("id", ""))
        if not eid or eid in seen:
            continue
        record = {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "saas_provider": "github",
            "event_id": eid,
            "event_type": ev.get("type"),
            "actor": (ev.get("actor") or {}).get("login"),
            "repo": (ev.get("repo") or {}).get("name"),
            "public": ev.get("public"),
            "created_at": ev.get("created_at"),
        }
        out.write(json.dumps(record) + "\n")
        st.write(eid + "\n")
        seen.add(eid)
        written += 1

print(f"Wrote {written} new GitHub SaaS API events to {LOG_FILE}")
