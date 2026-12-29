#!/usr/bin/env python3
"""SaaS audit-log collector (source_type=saas_api).

Polls a REST audit-log API incrementally and appends NORMALIZED JSON lines to
$COLLECTOR_LOG_DIR/saas.json.log, which the SIEM reads.

Works with the local mock API (default) or a REAL SaaS API: change only .env
  SAAS_API_URL, SAAS_API_KEY, SAAS_AUTH_HEADER / SAAS_AUTH_PREFIX (e.g. Authorization / "Bearer ")
  SAAS_DATA_KEY     key holding the list of events in the response (default: data; empty = response IS the list)
  SAAS_CURSOR_PARAM query parameter for the cursor (default: since_id)
  SAAS_NEXT_KEY     response key with the next cursor (default: next_cursor)
  SAAS_ID_FIELD     event field used as the cursor / dedupe id (default: id)
  SAAS_FIELD_MAP    JSON mapping normalized-field -> source field (see DEFAULT_MAP)

State (state/saas_state.json) stores the cursor, so re-runs never create duplicates.
Retries: network errors and 5xx -> exponential backoff; 429 -> honor Retry-After, then backoff.
Schedule: cron every minute (see ansible/roles/collectors).  Run once manually:  python3 saas_api_collector.py -v
"""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

DEFAULT_MAP = {"timestamp": "ts", "user": "actor", "event_action": "action", "event_outcome": "outcome",
               "srcip": "ip", "target": "target", "user_agent": "user_agent", "details": "details"}


def cfg():
    e = os.environ.get
    return {
        "url": e("SAAS_API_URL", "https://victim.local/saas-api/logs.php"),
        "key": e("SAAS_API_KEY", ""),
        "auth_header": e("SAAS_AUTH_HEADER", "X-API-Key"),
        "auth_prefix": e("SAAS_AUTH_PREFIX", ""),
        "verify": e("SAAS_VERIFY_TLS", "true").lower() == "true",
        "data_key": e("SAAS_DATA_KEY", "data"),
        "cursor_param": e("SAAS_CURSOR_PARAM", "since_id"),
        "next_key": e("SAAS_NEXT_KEY", "next_cursor"),
        "id_field": e("SAAS_ID_FIELD", "id"),
        "field_map": json.loads(e("SAAS_FIELD_MAP", "") or json.dumps(DEFAULT_MAP)),
        "page_limit": int(e("SAAS_PAGE_LIMIT", "200")),
        "max_pages": int(e("SAAS_MAX_PAGES", "50")),
        "retries": int(e("SAAS_RETRIES", "5")),
        "out": os.path.join(e("COLLECTOR_LOG_DIR", "/var/log/siem-collectors"), "saas.json.log"),
        "state": os.path.join(e("COLLECTOR_STATE_DIR", "/opt/siem-project/state"), "saas_state.json"),
    }


def fetch(c, cursor, log):
    """GET one page with retry/backoff. Returns parsed JSON."""
    qs = urllib.parse.urlencode({c["cursor_param"]: cursor, "limit": c["page_limit"]})
    req = urllib.request.Request(f'{c["url"]}?{qs}', headers={c["auth_header"]: c["auth_prefix"] + c["key"],
                                                              "Accept": "application/json"})
    ctx = None if c["verify"] else ssl._create_unverified_context()
    for attempt in range(c["retries"] + 1):
        try:
            with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
                return json.load(r)
        except urllib.error.HTTPError as err:
            if err.code == 429:
                wait = float(err.headers.get("Retry-After", 0)) or common.backoff_delay(attempt)
                log.warning("429 rate limited, sleeping %.1fs (attempt %d)", wait, attempt + 1)
                common.sleep(wait)
            elif err.code >= 500:
                wait = common.backoff_delay(attempt)
                log.warning("HTTP %d, retry in %.1fs (attempt %d)", err.code, wait, attempt + 1)
                common.sleep(wait)
            else:
                raise  # 4xx (e.g. 401 bad key) will not fix itself
        except (urllib.error.URLError, TimeoutError, ConnectionError) as err:
            wait = common.backoff_delay(attempt)
            log.warning("network error %s, retry in %.1fs (attempt %d)", err, wait, attempt + 1)
            common.sleep(wait)
    raise RuntimeError("giving up after %d retries" % c["retries"])


def normalize(raw, c):
    fm = c["field_map"]
    ev = {"timestamp": raw.get(fm["timestamp"]), "source_type": "saas_api", "saas_app": "mock-saas",
          "event_action": raw.get(fm["event_action"]), "event_outcome": raw.get(fm["event_outcome"]),
          "user": raw.get(fm["user"]), "srcip": raw.get(fm["srcip"]), "target": raw.get(fm.get("target", "target")),
          "user_agent": raw.get(fm.get("user_agent", "user_agent")), "raw_id": raw.get(c["id_field"])}
    return {k: v for k, v in ev.items() if v is not None}


def run(verbose=False):
    common.load_env()
    log = common.get_logger("saas_collector")
    if verbose:
        log.setLevel("DEBUG")
    c = cfg()
    state = common.read_state(c["state"], {"cursor": 0})
    cursor, total = state["cursor"], 0
    for _ in range(c["max_pages"]):
        body = fetch(c, cursor, log)
        items = body if not c["data_key"] else body.get(c["data_key"], [])
        if not items:
            break
        events = [normalize(i, c) for i in items]
        common.append_jsonl(c["out"], events)            # 1) write events
        cursor = body.get(c["next_key"]) or max(int(i[c["id_field"]]) for i in items)
        common.write_state(c["state"], {"cursor": cursor})  # 2) THEN advance cursor (at-least-once; no loss)
        total += len(events)
        if len(items) < c["page_limit"]:
            break
    log.info("collected %d events, cursor=%s", total, cursor)
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-v", "--verbose", action="store_true")
    sys.exit(run(ap.parse_args().verbose))
