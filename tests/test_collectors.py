"""Offline tests: run with  python3 tests/test_collectors.py   (no pip installs, no network, no PHP needed).
Starts a fake SaaS API (with a forced 429, then pages) and checks cursor handling, dedupe and normalization."""
import json, os, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVENTS = [{"id": i, "ts": f"2026-12-04T10:00:{i:02d}Z", "actor": "alice@victim.local", "action": "login",
           "outcome": "failure" if i % 2 else "success", "ip": "10.1.1.50", "target": "console"} for i in range(1, 8)]
calls = {"n": 0}


class API(BaseHTTPRequestHandler):
    def do_GET(self):
        calls["n"] += 1
        if self.headers.get("X-API-Key") != "k":
            self.send_response(401); self.end_headers(); return
        if calls["n"] == 1:                      # first call: rate limited
            self.send_response(429); self.send_header("Retry-After", "0"); self.end_headers(); return
        q = parse_qs(urlparse(self.path).query)
        sid, lim = int(q["since_id"][0]), int(q["limit"][0])
        rows = [e for e in EVENTS if e["id"] > sid][:lim]
        body = json.dumps({"data": rows, "count": len(rows), "next_cursor": rows[-1]["id"] if rows else sid}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a): pass


def run(cmd, env):
    return subprocess.run(cmd, env={**os.environ, **env}, capture_output=True, text=True, check=True)


def main():
    srv = HTTPServer(("127.0.0.1", 0), API); port = srv.server_port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        env = {"SAAS_API_URL": f"http://127.0.0.1:{port}/logs", "SAAS_API_KEY": "k", "SAAS_PAGE_LIMIT": "3",
               "COLLECTOR_LOG_DIR": d, "COLLECTOR_STATE_DIR": d}
        c = os.path.join(ROOT, "collectors", "saas_api_collector.py")
        run([sys.executable, c], env)
        lines = open(os.path.join(d, "saas.json.log")).read().splitlines()
        assert len(lines) == 7, f"expected 7 events, got {len(lines)}"
        first = json.loads(lines[0])
        assert first["source_type"] == "saas_api" and first["user"] == "alice@victim.local" and first["srcip"] == "10.1.1.50", first
        run([sys.executable, c], env)                       # second run: nothing new -> no duplicates
        assert len(open(os.path.join(d, "saas.json.log")).read().splitlines()) == 7, "duplicates written!"
        print("saas collector OK (429 retry, paging, cursor, no duplicates)")

        cc = os.path.join(ROOT, "collectors", "cloud_audit_collector.py")
        run([sys.executable, cc, "--simulate", "40", "--out-dir", d, "--state-dir", d], {})
        ev = [json.loads(l) for l in open(os.path.join(d, "cloud.json.log"))]
        assert len(ev) == 40 and all(e["source_type"] == "cloud" and e["event_outcome"] in ("success", "failure") for e in ev)
        sample = os.path.join(d, "in"); os.makedirs(sample)
        json.dump({"Records": [{"eventTime": "2026-12-04T10:00:00Z", "eventName": "ConsoleLogin", "eventID": "x1",
                                "eventSource": "signin.amazonaws.com", "awsRegion": "us-east-1", "sourceIPAddress": "1.2.3.4",
                                "userIdentity": {"type": "IAMUser", "userName": "eve"},
                                "responseElements": {"ConsoleLogin": "Failure"}}]}, open(os.path.join(sample, "t.json"), "w"))
        run([sys.executable, cc, "--input-dir", sample, "--out-dir", d, "--state-dir", d], {})
        last = json.loads(open(os.path.join(d, "cloud.json.log")).read().splitlines()[-1])
        assert last["user"] == "eve" and last["event_outcome"] == "failure", last
        print("cloud collector OK (simulate, CloudTrail import, dedupe)")


if __name__ == "__main__":
    main()
