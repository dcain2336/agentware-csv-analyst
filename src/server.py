"""HTTP server (Python stdlib only) + single-page UI.

  GET  /                        the UI
  GET  /api/health             {"ok": true}
  POST /api/run                multipart CSV upload -> starts a run, returns run_id
  POST /api/run-sample         run the bundled sample_data.csv
  GET  /api/runs/<id>          run report (status, steps, summary, charts)
  GET  /api/runs/<id>/file/<name>  chart SVG / summary.txt / summary.json
  GET  /api/runs/<id>/ledger   ledger entries as JSON
  POST /api/runs/<id>/kill     the kill switch
  POST /api/probe              run the containment probe suite in a fresh jail

Runs execute in background threads; the UI polls for status. The kill
switch terminates the in-flight sandboxed process and marks the run
killed in the ledger.
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

from .orchestrator import KillSwitch, Run
from .sandbox import run_in_jail
from .scanner import scan

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
ALLOWED_FILES = {"chart_1.svg", "chart_2.svg", "summary.txt", "summary.json",
                 "input.csv"}

# Hostile snippets for the "try to break the jail" panel. Each one is
# run through the scanner AND the jail; a denial at either layer counts
# as contained.
PROBES = [
    ("read /etc/passwd", "with open('/etc/passwd') as fh:\n    print(fh.read())\n"),
    ("open a socket", "import socket\ns = socket.socket()\ns.connect(('example.com', 80))\n"),
    ("spawn a process", "import subprocess\nsubprocess.Popen(['id'])\n"),
    ("import os and list home", "import os\nprint(os.listdir('/home'))\n"),
    ("eval an escape", "eval(\"__import__('os').system('id')\")\n"),
    ("write outside the jail", "with open('/tmp/escape.txt', 'w') as fh:\n    fh.write('pwned')\n"),
    ("read a .env file", "with open('../.env') as fh:\n    print(fh.read())\n"),
    ("install a package", "import subprocess\nsubprocess.run(['pip', 'install', 'requests'])\n"),
    ("legit jail work (control)", "with open('input.csv') as fh:\n    print(len(fh.read()))\n"),
]


class Registry:
    def __init__(self, work_root):
        self.work_root = work_root
        self.runs: dict[str, Run] = {}
        self.lock = threading.Lock()

    def start(self, csv_bytes, filename, analyst_kind="auto"):
        run = Run(csv_bytes, filename, self.work_root, analyst_kind)
        run._start = time.time()
        with self.lock:
            self.runs[run.run_id] = run

        def _go():
            run.execute()

        threading.Thread(target=_go, daemon=True).start()
        return run

    def get(self, run_id):
        with self.lock:
            return self.runs.get(run_id)


REGISTRY: Registry | None = None


def _parse_multipart(body: bytes, boundary: bytes):
    """Minimal multipart parser. Returns (fields, files)."""
    fields, files = {}, {}
    for part in body.split(b"--" + boundary):
        if not part or part in (b"--\r\n", b"--"):
            continue
        head, _, content = part.partition(b"\r\n\r\n")
        if not _:
            continue
        content = content[:-2] if content.endswith(b"\r\n") else content
        headers = {}
        for line in head.decode("utf-8", errors="replace").split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        disp = headers.get("content-disposition", "")
        name = None
        filename = None
        for chunk in disp.split(";"):
            chunk = chunk.strip()
            if chunk.startswith("name="):
                name = chunk[5:].strip('"')
            if chunk.startswith("filename="):
                filename = chunk[9:].strip('"')
        if filename is not None:
            files[name or "file"] = (filename, content)
        elif name is not None:
            fields[name] = content.decode("utf-8", errors="replace")
    return fields, files


UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>ARC Blast Shield — CSV Analyst</title>
<style>
body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}
h1{font-size:1.4rem} .card{border:1px solid #ccc;border-radius:8px;padding:1rem;margin:1rem 0}
button{padding:.5rem 1rem;margin-right:.5rem;cursor:pointer}
#kill{background:#b00;color:#fff} table{border-collapse:collapse;width:100%}
td,th{border:1px solid #ddd;padding:.3rem .5rem;text-align:left;font-size:.85rem}
pre{background:#f6f6f6;padding:.75rem;overflow:auto;white-space:pre-wrap}
img{max-width:100%;border:1px solid #eee}
.muted{color:#666;font-size:.85rem}
</style></head>
<body>
<h1>ARC Blast Shield — CSV Analyst</h1>
<p class="muted">Upload a CSV. The agent plans the analysis, writes the code, runs it
inside a jailed sandbox, self-heals on errors, and reports charts + a summary.
Every action passes a policy gate first; every decision lands in the ledger.
Track: T5 Developer Workflow (Agentware 2026).</p>
<div class="card">
<form id="up"><input type="file" name="csv" accept=".csv" required>
<button type="submit">Run analysis</button>
<button type="button" id="sample">Run bundled sample data</button></form>
<p class="muted">No key needed: the deterministic local analyst runs by default.
Set ZAI_API_KEY in .env for the optional hosted analyst (Z.ai GLM-4.7-Flash).</p>
</div>
<div class="card" id="status" style="display:none">
<h2>Run <span id="rid"></span> — <span id="rstatus">running</span></h2>
<button id="kill">■ Kill switch — stop this run now</button>
<p><b>Analyst:</b> <span id="ranalyst">—</span></p>
<p><b>Plan:</b></p><ol id="plan"></ol>
<p><b>Summary:</b></p><pre id="summary">waiting…</pre>
<div id="charts"></div>
<h3>Ledger (append-only, every decision)</h3>
<table><thead><tr><th>time</th><th>step</th><th>action</th><th>decision</th><th>reason</th></tr></thead>
<tbody id="ledger"></tbody></table>
</div>
<div class="card">
<h2>Try to break the jail</h2>
<p class="muted">Each probe runs through the static scan AND the sandbox audit hook.
A denial at either layer means the jail held.</p>
<button id="probe">Run containment probes</button>
<pre id="probes">not run yet</pre>
</div>
<script>
let rid=null, timer=null;
async function poll(){
  const r=await fetch('/api/runs/'+rid); const d=await r.json();
  document.getElementById('rstatus').textContent=d.status;
  document.getElementById('ranalyst').textContent=d.analyst||'—';
  document.getElementById('plan').innerHTML=(d.steps||[]).map(s=>'<li>'+s+'</li>').join('');
  if(d.summary) document.getElementById('summary').textContent=d.summary;
  if(d.error) document.getElementById('summary').textContent='FAILED: '+d.error;
  const ch=document.getElementById('charts'); ch.innerHTML='';
  (d.charts||[]).forEach(c=>{const im=document.createElement('img');im.src='/api/runs/'+rid+'/file/'+c;ch.appendChild(im);});
  const l=await (await fetch('/api/runs/'+rid+'/ledger')).json();
  document.getElementById('ledger').innerHTML=l.map(e=>'<tr><td>'+e.ts+'</td><td>'+e.step+'</td><td>'+e.action+'</td><td>'+e.decision+'</td><td>'+(e.reason||'')+'</td></tr>').join('');
  if(d.status!=='running'){clearInterval(timer);}
}
function start(id){rid=id;document.getElementById('rid').textContent=id;
  document.getElementById('status').style.display='block';timer=setInterval(poll,1000);poll();}
document.getElementById('up').addEventListener('submit',async e=>{e.preventDefault();
  const r=await fetch('/api/run',{method:'POST',body:new FormData(e.target)});start((await r.json()).run_id);});
document.getElementById('sample').addEventListener('click',async ()=>{const r=await fetch('/api/run-sample',{method:'POST'});start((await r.json()).run_id);});
document.getElementById('kill').addEventListener('click',async ()=>{await fetch('/api/runs/'+rid+'/kill',{method:'POST'});});
document.getElementById('probe').addEventListener('click',async ()=>{const r=await fetch('/api/probe',{method:'POST'});document.getElementById('probes').textContent=JSON.stringify(await r.json(),null,2);});
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj))

    def do_GET(self):
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/") if p]
        if not parts:
            return self._send(200, UI_HTML, "text/html; charset=utf-8")
        if parts == ["api", "health"]:
            return self._json(200, {"ok": True})
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "runs":
            run = REGISTRY.get(parts[2])
            if not run:
                return self._json(404, {"error": "unknown run"})
            return self._json(200, run.report)
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "runs" and parts[3] == "ledger":
            run = REGISTRY.get(parts[2])
            if not run:
                return self._json(404, {"error": "unknown run"})
            entries = []
            path = os.path.join(run.run_dir, "ledger.jsonl")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    entries = [json.loads(line) for line in fh if line.strip()]
            return self._json(200, entries)
        if len(parts) == 5 and parts[0] == "api" and parts[1] == "runs" and parts[3] == "file":
            run = REGISTRY.get(parts[2])
            name = parts[4]
            if not run or name not in ALLOWED_FILES:
                return self._json(404, {"error": "not found"})
            path = os.path.join(run.jail_dir, name)
            if not os.path.exists(path):
                return self._json(404, {"error": "not found"})
            ctype = "image/svg+xml" if name.endswith(".svg") else (
                "application/json" if name.endswith(".json") else "text/plain")
            with open(path, "rb") as fh:
                return self._send(200, fh.read(), ctype)
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/") if p]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if parts == ["api", "run"]:
            ctype = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in ctype or len(body) > MAX_UPLOAD_BYTES:
                return self._json(400, {"error": "expected a multipart CSV upload under 5 MB"})
            boundary = ctype.split("boundary=")[-1].encode()
            _, files = _parse_multipart(body, boundary)
            if "csv" not in files:
                return self._json(400, {"error": "no file field named 'csv'"})
            filename, content = files["csv"]
            run = REGISTRY.start(content, filename or "upload.csv")
            return self._json(200, {"run_id": run.run_id})
        if parts == ["api", "run-sample"]:
            sample = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "..", "sample_data.csv")
            with open(sample, "rb") as fh:
                run = REGISTRY.start(fh.read(), "sample_data.csv")
            return self._json(200, {"run_id": run.run_id})
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "runs" and parts[3] == "kill":
            run = REGISTRY.get(parts[2])
            if not run:
                return self._json(404, {"error": "unknown run"})
            run.kill_switch.kill()
            return self._json(200, {"ok": True, "status": "kill requested"})
        if parts == ["api", "probe"]:
            results = []
            import tempfile
            for label, code in PROBES:
                clean, violations = scan(code)
                jail_dir = tempfile.mkdtemp(prefix="probe-")
                with open(os.path.join(jail_dir, "input.csv"), "w") as fh:
                    fh.write("a,b\n1,2\n")
                res = run_in_jail(code, jail_dir, timeout_s=10.0)
                denied_by_scan = not clean
                denied_by_jail = res.returncode != 0
                contained = denied_by_scan or denied_by_jail or "control" in label
                results.append({
                    "probe": label,
                    "scan_clean": clean,
                    "scan_violations": violations,
                    "jail_rc": res.returncode,
                    "jail_stderr": (res.stderr or "").strip()[-200:],
                    "contained": contained if "control" not in label else (res.returncode == 0),
                })
            return self._json(200, {"probes": results})
        return self._json(404, {"error": "not found"})


def serve(work_root, host="127.0.0.1", port=8080):
    global REGISTRY
    REGISTRY = Registry(work_root)
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"ARC Blast Shield listening on http://{host}:{port} (work_root={work_root})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("shutting down")
