"""Findings model + thread-safe logging and reporting."""
import json, logging, threading, time
from dataclasses import dataclass, asdict, field
from pathlib import Path

_lock = threading.Lock()

@dataclass
class Finding:
    url: str
    param: str
    payload: str
    technique: str            # error-based | boolean-based | time-based
    evidence: str
    severity: str = "HIGH"

class Reporter:
    def __init__(self, log_file, json_file, html_file):
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(
            filename=log_file,
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )
        self.log = logging.getLogger("sqli")
        self.json_file, self.html_file = json_file, html_file
        self.findings: list[Finding] = []

    def info(self, msg):        self.log.info(msg)
    def error(self, msg):       self.log.error(msg)

    def add(self, f: Finding):
        with _lock:
            # de-dup by (url, param, technique)
            if any(x.url == f.url and x.param == f.param
                   and x.technique == f.technique for x in self.findings):
                return
            self.findings.append(f)
            self.log.warning("FINDING %s %s [%s] payload=%r",
                             f.technique, f.url, f.param, f.payload)

    def flush(self):
        Path(self.json_file).write_text(
            json.dumps([asdict(f) for f in self.findings], indent=2))
        rows = "\n".join(
            f"<tr><td>{f.technique}</td><td>{f.url}</td><td>{f.param}</td>"
            f"<td><code>{f.payload}</code></td><td>{f.evidence}</td></tr>"
            for f in self.findings)
        Path(self.html_file).write_text(f"""<!doctype html><html><head>
<meta charset=utf-8><title>SQLi Report</title>
<style>body{{font-family:sans-serif}}table{{border-collapse:collapse}}
td,th{{border:1px solid #ccc;padding:6px}}code{{background:#f4f4f4}}</style>
</head><body><h1>SQL Injection Findings</h1>
<p>{len(self.findings)} finding(s) — generated {time.ctime()}</p>
<table><tr><th>Technique</th><th>URL</th><th>Param</th>
<th>Payload</th><th>Evidence</th></tr>{rows}</table></body></html>""")
        print(f"[+] {len(self.findings)} finding(s) written to {self.json_file}")