"""Tiny containerized 'orders' service. Logs ONE key=value line per request to stdout.
Docker's json-file driver wraps it; a SIEM field extraction parses it:
  <iso-ts> container-app level=INFO event=login user=alice srcip=10.1.1.100 outcome=failure msg="..."
Endpoints:  POST /login (user=..&password=..)   GET /orders   POST /orders   GET /boom
Demo credentials are placeholders for the lab only (env DEMO_PASSWORD, default 'lab-demo-pass')."""
import os, json, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

USERS = {"alice", "bob"}
PASSWORD = os.environ.get("DEMO_PASSWORD", "lab-demo-pass")


def log(level, event, user, ip, outcome, msg):
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f'{ts} container-app level={level} event={event} user={user or "-"} srcip={ip} outcome={outcome} msg={json.dumps(msg)}', flush=True)


class H(BaseHTTPRequestHandler):
    def _reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def _ip(self):
        return self.client_address[0]

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        user = (form.get("user") or [""])[0]
        if self.path == "/login":
            ok = user in USERS and (form.get("password") or [""])[0] == PASSWORD
            log("INFO" if ok else "WARN", "login", user, self._ip(), "success" if ok else "failure", "login attempt")
            return self._reply(200 if ok else 401, {"ok": ok})
        if self.path == "/orders":
            log("INFO", "order_create", user, self._ip(), "success", "order created")
            return self._reply(201, {"ok": True})
        self._reply(404, {"error": "not found"})

    def do_GET(self):
        if self.path == "/orders":
            log("INFO", "order_list", "-", self._ip(), "success", "orders listed")
            return self._reply(200, {"orders": []})
        if self.path == "/boom":
            log("ERROR", "error", "-", self._ip(), "failure", "demo failure")
            return self._reply(500, {"error": "boom"})
        self._reply(404, {"error": "not found"})

    def log_message(self, *a):   # silence default access log; we emit our own structured line
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8081), H).serve_forever()
