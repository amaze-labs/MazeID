#!/usr/bin/env python3
"""Stand-in for the portal's POST /radius/authorize, POST /radius/reject and POST /radius/accounting (stdlib only).

allow-list file: JSON {"<serial hex lower>": "<vlan>"}; re-read on every request so tests can edit it live.
Every request is appended to the log file (one JSON line) so tests can assert "the stub was / was not called".
The optional fields (server, tls_version, tls_cipher, cert_issuer, started_at) are never needed to decide; the log
line repeats them under "optional" with "started_at_ok" = the portal's own format check (epoch seconds, optional
fraction, within 60 s of this clock), so the harness can assert what FreeRADIUS really sends.
"""
import json, os, re, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOW = os.environ.get("ALLOW_FILE", "/work/allow.json")
LOG = os.environ.get("LOG_FILE", "/work/stub.log")
SECRET = os.environ["PORTAL_RADIUS_SECRET"]
OPTIONAL = ("server", "tls_version", "tls_cipher", "cert_issuer", "started_at")
EPOCH = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,9})?")  # same as backend/mazeid/radius.py _EPOCH


def started_at_ok(raw, now):
    return isinstance(raw, str) and bool(EPOCH.fullmatch(raw.strip())) and abs(float(raw) - now) <= 60


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n)
        if self.path not in ("/radius/authorize", "/radius/reject", "/radius/accounting"):
            return self._send(404, {"reason": "not_found"})
        if self.headers.get("X-Radius-Secret") != SECRET:
            return self._send(401, {"reason": "bad_secret"})
        if self.path in ("/radius/reject", "/radius/accounting"):
            # records the body; the real portal dedupes rejects it decided itself, the stub just counts calls
            with open(LOG, "a") as f:
                f.write(json.dumps({"t": time.time(), "path": self.path, "body": raw.decode("utf-8", "replace")}) + "\n")
            self.send_response(204)
            self.end_headers()
            return
        try:
            req = json.loads(raw)
        except ValueError:
            return self._send(400, {"reason": "bad_json"})
        try:
            with open(ALLOW) as f:
                allow = json.load(f)
        except (OSError, ValueError):
            allow = {}
        serial = req.get("serial", "")
        vlan = allow.get(serial)
        now = time.time()
        optional = {k: req.get(k) for k in OPTIONAL if k in req}
        optional["started_at_ok"] = started_at_ok(req.get("started_at"), now)
        with open(LOG, "a") as f:
            f.write(json.dumps({"t": now, "path": self.path, "req": req, "optional": optional, "allowed": vlan is not None}) + "\n")
        if vlan is None:
            return self._send(403, {"reason": "unknown_serial"})
        self._send(200, {
            "reply:Tunnel-Type": "VLAN",
            "reply:Tunnel-Medium-Type": "IEEE-802",
            "reply:Tunnel-Private-Group-Id": vlan,
            "reply:Session-Timeout": "3600",  # portal contract
            "reply:Class": "mazeid:stubtoken",  # accounting token (portal contract)
            "reply:Acct-Interim-Interval": "300",
        })

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
