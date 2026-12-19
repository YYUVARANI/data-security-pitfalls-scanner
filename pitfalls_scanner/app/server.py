import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from . import scanner, store, report

BASE = Path(__file__).resolve().parent.parent
STATIC = BASE / "static"

def do_scan(raw_path):
    root = Path(raw_path) if raw_path else BASE / "sample_company"
    if not root.is_absolute(): root = BASE / root
    if not root.is_dir(): return None, None, None
    findings, files = scanner.scan_folder(str(root))
    findings = store.apply_status(findings)
    return findings, store.summary(findings, files), str(root)

class Handler(BaseHTTPRequestHandler):
    def _send(self, body, ctype="application/json", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/": return self._send((STATIC / "index.html").read_bytes(), "text/html")
        if u.path in ("/api/scan", "/api/report", "/api/export"):
            findings, s, root = do_scan(q.get("path", [""])[0])
            if findings is None: return self._send(json.dumps({"error": "Folder not found"}), code=400)
            if u.path == "/api/scan": return self._send(json.dumps({"findings": findings, "summary": s, "root": root}))
            if u.path == "/api/report": return self._send(report.build_report(findings, s), "text/plain; charset=utf-8")
            return self._send(report.export_intel(findings))
        self._send("Not found", "text/plain", 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        d = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/api/status": store.set_status(d["id"], d["status"])
        elif self.path == "/api/reset": store.reset()
        self._send('{"ok":true}')

    def log_message(self, *a): pass

def run(port=8000):
    print(f"Data Security Pitfalls Scanner running at http://localhost:{port}  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
