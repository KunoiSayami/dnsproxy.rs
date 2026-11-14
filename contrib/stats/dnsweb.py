#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""dnsweb: read-only web dashboard for the dnsstat JSONL records.

  dnsweb.py [--dir ~/dns/stats] [--listen 127.0.0.1] [--port 8790]

Serves dnsweb.html / dnsweb.js / dnsweb.css from this script's directory and
GET api/stats?range=6h|24h|3d|7d|30d (JSON).  It only reads the stats
directory; there is no write path.  Bind it to localhost and put it behind
nginx with authentication: the page shows upstream names and traffic volume.
Upstream labels are cut to scheme://host:port, so DoH paths never leave the
host even if an older record contains one.

Python stdlib only; reuses dnsstat.py's merge code (same directory).
"""
import argparse
import json
import re
import sys
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dnsstat  # noqa: E402

# range -> (span seconds, bucket seconds)
RANGES = {
    "6h": (6 * 3600, 300),
    "24h": (24 * 3600, 900),
    "3d": (3 * 86400, 3600),
    "7d": (7 * 86400, 7200),
    "30d": (30 * 86400, 21600),
}
STATIC = {
    "/": ("dnsweb.html", "text/html; charset=utf-8"),
    "/index.html": ("dnsweb.html", "text/html; charset=utf-8"),
    "/dnsweb.js": ("dnsweb.js", "text/javascript; charset=utf-8"),
    "/dnsweb.css": ("dnsweb.css", "text/css; charset=utf-8"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
LABEL_RE = re.compile(r"^((?:\w+://)?[^/\s?]+).*$", re.S)
RESULT_TTL = 30.0  # s; records are written every 5 min, so this is plenty fresh


def clean(lbl: str) -> str:
    """Drop everything after scheme://host:port (DoH paths are secrets)."""
    return LABEL_RE.sub(r"\1", lbl)


def clean_keys(d: dict) -> dict:
    out: dict = {}
    for k, v in d.items():
        k = clean(k)
        if k in out and isinstance(v, (int, float)) and isinstance(out[k], (int, float)):
            out[k] += v
        else:
            out[k] = v
    return out


def sanitize(rec: dict) -> dict:
    for f in ("answered_by", "latency", "upstreams", "roles", "h3_fallback"):
        if isinstance(rec.get(f), dict):
            rec[f] = clean_keys(rec[f])
    return rec


class Store:
    """Parsed JSONL files, re-read only when a file's mtime/size changes."""

    def __init__(self, d: Path) -> None:
        self.dir = d
        self.files: dict = {}
        self.lock = threading.Lock()

    @staticmethod
    def load(p: Path) -> list:
        recs = []
        with p.open() as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    rec["_t"] = datetime.fromisoformat(rec["ts"]).timestamp()
                except (ValueError, KeyError, TypeError):
                    continue
                recs.append(sanitize(rec))
        return recs

    def records(self, since: float) -> list:
        # daily files are named by local date; one day of slack covers TZ edges
        first_day = (datetime.fromtimestamp(since).astimezone() - timedelta(days=1)).strftime("%Y-%m-%d")
        out = []
        with self.lock:
            paths = sorted(self.dir.glob("????-??-??.jsonl"))
            alive = {str(p) for p in paths}
            for k in list(self.files):
                if k not in alive:
                    del self.files[k]
            for p in paths:
                if p.stem < first_day:
                    continue
                try:
                    st = p.stat()
                except FileNotFoundError:
                    continue
                key = (st.st_mtime_ns, st.st_size)
                cached = self.files.get(str(p))
                if cached is None or cached[0] != key:
                    cached = (key, self.load(p))
                    self.files[str(p)] = cached
                out.extend(r for r in cached[1] if r["_t"] >= since)
        out.sort(key=lambda r: r["_t"])
        return out


def default_err(m: "dnsstat.Merged") -> int:
    return sum(v["err"] - v["errors"].get("canceled", 0) for v in m.ups.values() if v["role"] == "default")


def rejected(m: "dnsstat.Merged") -> int:
    return sum(v for k, v in m.diag.items() if k.startswith("rejected"))


def bucket_json(t: int, m: "dnsstat.Merged | None") -> dict:
    if m is None or not m.records:
        return {"t": t, "records": 0}
    u = m.uncached
    return {
        "t": t,
        "records": m.records,
        "seconds": m.seconds,
        "queries": m.queries,
        "answered": dict(m.answered),
        "uncached": {"n": u.n, "p50": dnsstat.r2(u.pct(0.5)), "p90": dnsstat.r2(u.pct(0.9)), "p99": dnsstat.r2(u.pct(0.99))},
        "ups": {
            k: {"sent": v["sent"], "err": v["err"] - v["errors"].get("canceled", 0), "p50": dnsstat.r2(v["lat"].pct(0.5)), "p90": dnsstat.r2(v["lat"].pct(0.9))}
            for k, v in m.ups.items()
        },
        "servfail": m.rcode.get("SERVFAIL", 0),
        "rejected": rejected(m),
        "default_err": default_err(m),
    }


def build(store: Store, rng: str) -> dict:
    span, step = RANGES[rng]
    now = time.time()
    start = int(now - span) // step * step
    total = dnsstat.Merged()
    groups: dict = {}
    last_end = None
    for rec in store.records(start):
        total.add(rec)
        last_end = rec["_t"] + rec.get("interval_s", 0)
        groups.setdefault(int(rec["_t"]) // step * step, dnsstat.Merged()).add(rec)
    buckets = [bucket_json(t, groups.get(t)) for t in range(start, int(now) + 1, step)]
    out = total.to_json()
    out.update(
        {
            "range": rng,
            "step": step,
            "start": start,
            "now": now,
            "last_end": last_end,
            "default_err": default_err(total),
            "rejected": rejected(total),
            "servfail": total.rcode.get("SERVFAIL", 0),
            "buckets": buckets,
        }
    )
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "dnsweb"
    sys_version = ""
    store: Store
    cache: dict = {}
    cache_lock = threading.Lock()

    def log_message(self, *args) -> None:  # no per-request logging
        pass

    def send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if url.path in STATIC:
            name, ctype = STATIC[url.path]
            try:
                self.send(200, (HERE / name).read_bytes(), ctype)
            except OSError:
                self.send(500, b"missing static file\n", "text/plain")
            return
        if url.path == "/api/stats":
            rng = parse_qs(url.query).get("range", ["24h"])[0]
            if rng not in RANGES:
                self.send(400, b'{"error":"bad range"}', "application/json")
                return
            with self.cache_lock:
                hit = self.cache.get(rng)
                if hit is None or time.monotonic() - hit[0] > RESULT_TTL:
                    try:
                        body = json.dumps(build(self.store, rng), separators=(",", ":")).encode()
                    except Exception as e:  # keep serving; report the kind only
                        self.send(500, json.dumps({"error": type(e).__name__}).encode(), "application/json")
                        return
                    hit = (time.monotonic(), body)
                    self.cache[rng] = hit
            self.send(200, hit[1], "application/json")
            return
        self.send(404, b"not found\n", "text/plain")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default=dnsstat.DEFAULT_DIR)
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8790)
    a = ap.parse_args()
    Handler.store = Store(Path(a.dir).expanduser())
    srv = ThreadingHTTPServer((a.listen, a.port), Handler)
    srv.daemon_threads = True
    print(f"dnsweb listening on {a.listen}:{a.port}, stats {Handler.store.dir}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
