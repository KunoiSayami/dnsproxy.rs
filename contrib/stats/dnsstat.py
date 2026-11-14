#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""dnsstat: in-memory statistics for AdGuard dnsproxy --verbose output.

  dnsstat.py run [options] -- /usr/bin/dnsproxy ... --verbose
      Starts dnsproxy as a child, reads its log output from a pipe and keeps
      only aggregated counters in memory.  Every --interval seconds one JSON
      line is appended to <stats-dir>/<YYYY-MM-DD>.jsonl; files older than
      --keep-days are deleted.  Query names, client addresses and raw log
      lines are never written anywhere: DEBUG lines are dropped, other lines
      are forwarded to stderr (the journal) with query names, DoH paths and
      ?dns= payloads redacted.

  dnsstat.py summary [--since 24h] [--group hour|day] [--json]
      Merges the JSONL records and prints a report.

Python stdlib only.
"""
import argparse
import bisect
import json
import os
import re
import select
import signal
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

# Histogram bucket upper bounds (ms).  Changing them makes older records unmergeable.
EDGES_MS = (1, 2, 3, 5, 7, 10, 15, 20, 30, 40, 50, 70, 100, 125, 150, 175, 200, 250, 300, 350, 400, 450, 500, 600, 700, 800, 1000, 1250, 1500, 2000, 3000, 5000, 10000)
PENDING_MAX_AGE = 30.0  # s; unmatched starts/sends are dropped after this
TAG_MAX_AGE = 0.5  # s; a "resolved"/"cache" line must precede its reply this closely
F_SETPIPE_SZ = 1031
DEFAULT_PORTS = {"https": 443, "h3": 443, "tls": 853, "quic": 853, "tcp": 53, "udp": 53, "sdns": None}
DEFAULT_DIR = "~/dns/stats"

KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
REDACT = [
    (re.compile(r'((?:https|h3)://[^/\s"\\]+)/[^\s"\\?]*'), r"\1/<path>"),
    (re.compile(r"\?dns=[A-Za-z0-9_\-=]+"), "?dns=<redacted>"),
    (re.compile(r'\b(question|req|qname|name)=("(?:[^"\\]|\\.)*"|\S+)'), r"\1=<redacted>"),
]


def redact(line: str) -> str:
    for rx, rep in REDACT:
        line = rx.sub(rep, line)
    return line


# --------------------------------------------------------------------------- labels


def label(addr: str, _cache: dict = {}) -> str:
    """Upstream address -> display label without the (secret) DoH path."""
    lbl = _cache.get(addr)
    if lbl is None:
        m = re.match(r"^(\w+)://([^/]+)", addr)
        if m:
            scheme, host = m.groups()
            port = DEFAULT_PORTS.get(scheme)
            if scheme in ("udp",):
                lbl = host if ":" in host else f"{host}:53"
            else:
                if port and not re.search(r":\d+$", host):
                    host = f"{host}:{port}"
                lbl = f"{scheme}://{host}"
        else:
            lbl = addr if re.search(r":\d+$", addr) else f"{addr}:53"
        if len(_cache) < 4096:
            _cache[addr] = lbl
    return lbl


def discover_roles(child_argv: list) -> dict:
    """Map upstream label -> 'default' | 'domain' from the child's -u arguments."""
    roles: dict = {}

    def add(token: str, role: str) -> None:
        if token and token != "#":
            if roles.get(label(token)) != "default":
                roles[label(token)] = role

    def add_line(line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        if line.startswith("["):
            end = line.rfind("]")
            for tok in line[end + 1 :].split():
                add(tok, "domain")
        else:
            for tok in line.split():
                add(tok, "default")

    values = []
    it = iter(child_argv)
    for arg in it:
        if arg in ("-u", "--upstream"):
            values.append(next(it, ""))
        elif arg.startswith("--upstream="):
            values.append(arg.split("=", 1)[1])
    for v in values:
        p = Path(v)
        if "://" not in v and p.is_file():
            with p.open(errors="replace") as f:
                for line in f:
                    add_line(line)
        else:
            add_line(v)
    return roles


# --------------------------------------------------------------------------- aggregation


class Lat:
    __slots__ = ("samples",)

    def __init__(self) -> None:
        self.samples: list = []

    def add(self, ms: float) -> None:
        self.samples.append(ms)

    def to_json(self) -> dict:
        s = sorted(self.samples)
        n = len(s)
        hist = [0] * (len(EDGES_MS) + 1)
        for v in s:
            hist[bisect.bisect_left(EDGES_MS, v)] += 1

        def pct(q: float) -> float:
            return round(s[min(n - 1, int(q * n))], 2)

        return {
            "n": n,
            "sum": round(sum(s), 2),
            "max": round(s[-1], 2),
            "p50": pct(0.50),
            "p90": pct(0.90),
            "p99": pct(0.99),
            "hist": hist,
        }


class Upstream:
    __slots__ = ("sent", "ok", "err", "proto", "errors", "pend", "lat", "exact")

    def __init__(self) -> None:
        self.sent = self.ok = self.err = 0
        self.proto: Counter = Counter()
        self.errors: Counter = Counter()
        self.pend: deque = deque()
        self.lat = Lat()  # send/response FIFO pairing (approximate)
        self.exact = Lat()  # "exchange successfully finished ... duration=" (load_balance mode)


DUR_RE = re.compile(r"(\d+(?:\.\d+)?)(ns|us|\u00b5s|\u03bcs|ms|s|m|h)")
DUR_MS = {"ns": 1e-6, "us": 1e-3, "\u00b5s": 1e-3, "\u03bcs": 1e-3, "ms": 1.0, "s": 1e3, "m": 6e4, "h": 3.6e6}


def parse_duration_ms(v: str):
    """Go time.Duration string ('32.27ms', '1m2.5s', '850\u00b5s') -> milliseconds."""
    parts = DUR_RE.findall(v)
    if parts:
        return sum(float(n) * DUR_MS[u] for n, u in parts)
    try:
        return float(v) * 1e3
    except ValueError:
        return None


def error_kind(status: str) -> str:
    s = status.lower()
    if "context canceled" in s:
        return "canceled"
    if "timeout" in s or "deadline exceeded" in s:
        return "timeout"
    if "no addresses" in s or "dial" in s or "no route" in s or "refused" in s:
        return "dial"
    if "eof" in s or "reset" in s or "broken pipe" in s or "closed" in s:
        return "conn"
    if "tls" in s or "certificate" in s or "x509" in s:
        return "tls"
    if "status code" in s or "http" in s:
        return "http"
    return "other"


class Aggregator:
    def __init__(self, roles: dict, forward) -> None:
        self.roles = roles
        self.forward = forward
        self._midnight: dict = {}
        # state that survives interval boundaries
        self.starts: dict = {}  # (qname, qtype) -> deque[t]   (in memory only)
        self.tags: deque = deque()  # (t, source)
        self.ups: dict = defaultdict(Upstream)
        self.reset()

    def reset(self) -> None:
        self.queries = 0
        self.proto: Counter = Counter()
        self.clients: set = set()  # in memory only; only the count is written
        self.qtype: Counter = Counter()
        self.rcode: Counter = Counter()
        self.answered: Counter = Counter()
        self.lat: dict = defaultdict(Lat)
        self.h3_fallback: Counter = Counter()
        self.c: Counter = Counter()  # diagnostics
        self.other_kinds: Counter = Counter()
        for u in self.ups.values():
            u.sent = u.ok = u.err = 0
            u.proto = Counter()
            u.errors = Counter()
            u.lat = Lat()
            u.exact = Lat()

    # ---- parsing

    def ts(self, date: str, clock: str) -> float:
        base = self._midnight.get(date)
        if base is None:
            base = time.mktime(time.strptime(date, "%Y/%m/%d"))
            self._midnight = {date: base}
        h, m, s = clock.split(":")
        return base + int(h) * 3600 + int(m) * 60 + float(s)

    def feed(self, line: str) -> None:
        try:
            self._feed(line)
        except Exception:  # never let a malformed line take DNS down
            self.c["parse_errors"] += 1

    def _feed(self, line: str) -> None:
        if len(line) < 28 or line[4] != "/" or line[10] != " ":
            if line.strip():
                self.c["non_log_lines"] += 1
                self.forward(redact(line))
            return
        parts = line.split(" ", 3)
        if len(parts) < 4:
            self.c["non_log_lines"] += 1
            return
        date, clock, level, rest = parts
        if level != "DEBUG":
            self.forward(redact(line))

        # dump lines are ~80% of the volume: handle them first and cheaply
        if rest.startswith("in "):
            return
        if rest.startswith("out "):
            i = rest.find(' line="')
            if i < 0:
                return
            # Dumps of concurrent replies interleave line by line, so identify
            # lines by shape, never by position within a dump.
            content = rest[i + 7 : -1]
            if content.startswith(";; opcode:"):
                j = content.find("status: ")
                self.rcode[content[j + 8 :].split(",", 1)[0] if j >= 0 else "?"] += 1
            elif content.startswith(";") and not content.startswith(";;") and "\\tIN\\t" in content:
                self.finish(self.ts(date, clock), content)
            return

        kv_at = rest.find("=")
        head = rest[: rest.rfind(" ", 0, kv_at)] if kv_at > 0 else rest
        if head == "handling request":
            kv = dict(KV_RE.findall(rest))
            q = parse_question(kv.get("req", "").strip('"'))
            if q:
                self.queries += 1
                self.starts.setdefault(q, deque()).append(self.ts(date, clock))
        elif head == "handling new packet":
            kv = dict(KV_RE.findall(rest))
            self.proto[kv.get("proto", "?")] += 1
            raddr = kv.get("raddr", "")
            if raddr:
                self.clients.add(raddr.rsplit(":", 1)[0])
        elif head == "sending request":
            kv = dict(KV_RE.findall(rest))
            u = self.ups[label(kv.get("addr", "?"))]
            u.sent += 1
            u.proto[kv.get("proto", "?")] += 1
            u.pend.append(self.ts(date, clock))
        elif head == "response received":
            kv = dict(KV_RE.findall(rest))
            t = self.ts(date, clock)
            u = self.ups[label(kv.get("addr", "?"))]
            while u.pend and t - u.pend[0] > PENDING_MAX_AGE:
                u.pend.popleft()
                self.c["expired_sends"] += 1
            t0 = u.pend.popleft() if u.pend else None
            if kv.get("status") == "ok":
                u.ok += 1
                if t0 is not None:
                    u.lat.add((t - t0) * 1000)
            else:
                u.err += 1
                u.errors[error_kind(kv.get("status", ""))] += 1
        elif head == "resolved":
            kv = dict(KV_RE.findall(rest))
            self.tags.append((self.ts(date, clock), label(kv.get("upstream", "?"))))
        elif head == "exchange successfully finished":
            kv = dict(KV_RE.findall(rest))
            ms = parse_duration_ms(kv.get("duration", ""))
            if ms is not None:
                self.ups[label(kv.get("upstream", "?"))].exact.add(ms)
        elif head == "incoming https request":
            self.proto["https"] += 1
        elif head == "set upstream":
            self.roles[label(dict(KV_RE.findall(rest)).get("addr", "?"))] = "default"
        elif head == "upstream is reserved":
            self.roles.setdefault(label(dict(KV_RE.findall(rest)).get("addr", "?")), "domain")
        elif rest.startswith("replying from cache"):
            self.tags.append((self.ts(date, clock), "cache"))
        elif head == "exchange failed":
            self.tags.append((self.ts(date, clock), "error"))
        elif rest.startswith("got error, switching to http/2"):
            self.h3_fallback["tls_faster" if "faster" in rest else "quic_failed"] += 1
        elif head == "connection failed":
            self.c["dial_failed"] += 1
        elif level == "DEBUG" and len(self.other_kinds) < 64:
            self.other_kinds[head[:60]] += 1

    def finish(self, t: float, content: str) -> None:
        q = parse_question(content)
        if not q:
            return
        qt = q[1] if len(q[1]) <= 10 else "other"
        self.qtype[qt] += 1
        lat = None
        dq = self.starts.get(q)
        if dq:
            lat = (t - dq.popleft()) * 1000
            if not dq:
                del self.starts[q]
        else:
            self.c["uncorrelated_replies"] += 1
        while self.tags and t - self.tags[0][0] > TAG_MAX_AGE:
            self.tags.popleft()
            self.c["stale_tags"] += 1
        src = self.tags.popleft()[1] if self.tags else "unknown"
        self.answered[src] += 1
        if lat is not None:
            self.lat["all"].add(lat)
            self.lat[src].add(lat)

    # ---- output

    def expire(self, now: float) -> None:
        for key in [k for k, dq in self.starts.items() if now - dq[-1] > PENDING_MAX_AGE]:
            self.c["expired_requests"] += len(self.starts.pop(key))
        for u in self.ups.values():
            while u.pend and now - u.pend[0] > PENDING_MAX_AGE:
                u.pend.popleft()
                self.c["expired_sends"] += 1

    def snapshot(self, start: float, end: float) -> dict:
        self.expire(end)
        ups = {}
        for lbl, u in sorted(self.ups.items()):
            if not (u.sent or u.ok or u.err):
                continue
            ups[lbl] = {
                "role": self.roles.get(lbl, "other"),
                "sent": u.sent,
                "ok": u.ok,
                "err": u.err,
                "proto": dict(u.proto),
                "errors": dict(u.errors),
            }
            if u.exact.samples:
                ups[lbl]["latency"] = u.exact.to_json()
                ups[lbl]["latency_method"] = "exact"
            elif u.lat.samples:
                ups[lbl]["latency"] = u.lat.to_json()
                ups[lbl]["latency_method"] = "fifo"
        rec = {
            "ts": datetime.fromtimestamp(start).astimezone().isoformat(timespec="seconds"),
            "interval_s": round(end - start, 1),
            "queries": self.queries,
            "clients": len(self.clients),
            "proto": dict(self.proto),
            "qtype": dict(self.qtype),
            "rcode": dict(self.rcode),
            "answered_by": dict(self.answered),
            "latency": {k: v.to_json() for k, v in sorted(self.lat.items()) if v.samples},
            "upstreams": ups,
            "roles": {k: self.roles.get(k, "other") for k in self.answered if k not in ("cache", "error", "unknown")},
            "h3_fallback": dict(self.h3_fallback),
            "diag": dict(self.c),
        }
        if self.other_kinds:
            rec["other_kinds"] = dict(self.other_kinds)
        self.reset()
        return rec


def parse_question(s: str):
    """';example.com.\\tIN\\t A' (literal backslash-t) -> ('example.com.', 'A')."""
    parts = s.split("\\t")
    if len(parts) < 3:
        parts = s.split("\t")
        if len(parts) < 3:
            return None
    return parts[0].lstrip(";"), parts[-1].strip()


# --------------------------------------------------------------------------- run


def write_record(d: Path, rec: dict, keep_days: int) -> None:
    day = rec["ts"][:10]
    fd = os.open(d / f"{day}.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    cutoff = (datetime.now() - timedelta(days=keep_days)).strftime("%Y-%m-%d")
    for p in d.glob("????-??-??.jsonl"):
        if p.stem < cutoff:
            p.unlink(missing_ok=True)


def cmd_run(a) -> int:
    child = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if not child:
        sys.exit("dnsstat run: missing child command after --")
    d = Path(a.dir).expanduser()
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    roles = discover_roles(child)

    def forward(line: str) -> None:
        try:
            sys.stderr.write(line + "\n")
            sys.stderr.flush()
        except Exception:
            pass

    proc = subprocess.Popen(child, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    fd = proc.stdout.fileno()
    try:
        import fcntl

        fcntl.fcntl(fd, F_SETPIPE_SZ, 1 << 20)
    except OSError:
        pass

    def on_signal(sig, _frame):
        try:
            proc.send_signal(sig)
        except ProcessLookupError:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, on_signal)

    agg = Aggregator(roles, forward)
    forward(f"dnsstat: started pid={proc.pid}, {len(roles)} upstream labels, interval={a.interval}s, dir={d}")
    start = time.time()
    next_flush = (int(start) // a.interval + 1) * a.interval

    def flush(now: float) -> None:
        nonlocal start
        try:
            write_record(d, agg.snapshot(start, now), a.keep_days)
        except Exception as e:
            forward(f"dnsstat: writing stats failed: {e!r}")
        start = now

    buf = b""
    while True:
        r, _, _ = select.select([fd], [], [], max(0.0, next_flush - time.time()))
        if r:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            if len(buf) > 1 << 20:  # pathological line without newline
                buf = b""
                agg.c["oversized_lines"] += 1
            for raw in lines:
                agg.feed(raw.decode("utf-8", "replace"))
        now = time.time()
        if now >= next_flush:
            flush(now)
            while next_flush <= now:
                next_flush += a.interval
    if buf:
        agg.feed(buf.decode("utf-8", "replace"))
    rc = proc.wait()
    flush(time.time())
    forward(f"dnsstat: child exited rc={rc}")
    return rc if rc >= 0 else 128 - rc


# --------------------------------------------------------------------------- summary


UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def parse_since(s: str) -> datetime:
    m = re.fullmatch(r"(\d+)([mhd])", s)
    if m:
        n, u = int(m[1]), m[2]
        return datetime.now().astimezone() - timedelta(**{UNITS[u]: n})
    return datetime.fromisoformat(s).astimezone()


class MLat:
    """Mergeable latency: count/sum/max/histogram."""

    def __init__(self) -> None:
        self.n = 0
        self.sum = 0.0
        self.max = 0.0
        self.hist = [0] * (len(EDGES_MS) + 1)

    def merge(self, j: dict) -> None:
        if len(j["hist"]) != len(self.hist):  # written with different EDGES_MS
            return
        self.n += j["n"]
        self.sum += j["sum"]
        self.max = max(self.max, j["max"])
        for i, c in enumerate(j["hist"]):
            self.hist[i] += c

    def pct(self, q: float):
        if not self.n:
            return None
        target, cum = q * self.n, 0
        for i, c in enumerate(self.hist):
            if c and cum + c >= target:
                lo = EDGES_MS[i - 1] if i > 0 else 0.0
                hi = EDGES_MS[i] if i < len(EDGES_MS) else self.max
                return min(lo + (hi - lo) * (target - cum) / c, self.max)
            cum += c
        return self.max

    def to_json(self) -> dict:
        return {
            "n": self.n,
            "avg": round(self.sum / self.n, 2) if self.n else None,
            "p50": r2(self.pct(0.5)),
            "p90": r2(self.pct(0.9)),
            "p99": r2(self.pct(0.99)),
            "max": round(self.max, 2),
        }


def r2(v):
    return None if v is None else round(v, 2)


class Merged:
    def __init__(self) -> None:
        self.records = 0
        self.seconds = 0.0
        self.first = self.last = None
        self.queries = 0
        self.clients_max = 0
        self.users: Counter = Counter()  # queries by DoH login (Rust records since 9b6e71a)
        self.anonymous = 0
        self.login_queries = 0  # queries in records that carry the login split
        self.qtype: Counter = Counter()
        self.rcode: Counter = Counter()
        self.answered: Counter = Counter()
        self.roles: dict = {}
        self.lat: dict = defaultdict(MLat)
        self.uncached = MLat()
        self.ups: dict = defaultdict(lambda: {"role": "other", "sent": 0, "ok": 0, "err": 0, "proto": Counter(), "errors": Counter(), "rcodes": Counter(), "lat": MLat()})
        self.lat_methods: Counter = Counter()
        self.h3_fallback: Counter = Counter()
        self.diag: Counter = Counter()

    def add(self, rec: dict) -> None:
        self.records += 1
        self.seconds += rec["interval_s"]
        self.first = self.first or rec["ts"]
        self.last = rec["ts"]
        self.queries += rec["queries"]
        self.clients_max = max(self.clients_max, rec["clients"])
        if "users" in rec:
            self.users.update(rec["users"])
            self.anonymous += rec.get("anonymous", 0)
            self.login_queries += rec["queries"]
        self.qtype.update(rec["qtype"])
        self.rcode.update(rec["rcode"])
        self.answered.update(rec["answered_by"])
        self.roles.update(rec.get("roles", {}))
        for k, j in rec["latency"].items():
            self.lat[k].merge(j)
            if k not in ("all", "cache"):
                self.uncached.merge(j)
        for lbl, u in rec["upstreams"].items():
            m = self.ups[lbl]
            m["role"] = u["role"]
            for f in ("sent", "ok", "err"):
                m[f] += u[f]
            m["proto"].update(u["proto"])
            m["errors"].update(u["errors"])
            m["rcodes"].update(u.get("rcodes", {}))  # absent in Go-era records
            if "latency" in u:
                m["lat"].merge(u["latency"])
                self.lat_methods[u.get("latency_method", "fifo")] += 1
        self.h3_fallback.update(rec.get("h3_fallback", {}))
        self.diag.update(rec.get("diag", {}))

    def to_json(self) -> dict:
        return {
            "first": self.first,
            "last": self.last,
            "records": self.records,
            "seconds": round(self.seconds, 1),
            "queries": self.queries,
            "qps": round(self.queries / self.seconds, 3) if self.seconds else None,
            "clients_max": self.clients_max,
            "users": dict(self.users.most_common()),
            "anonymous": self.anonymous,
            "login_queries": self.login_queries,
            "qtype": dict(self.qtype.most_common()),
            "rcode": dict(self.rcode.most_common()),
            "answered_by": {k: {"role": self.role(k), "count": v, "latency": self.lat[k].to_json() if k in self.lat else None} for k, v in self.answered.most_common()},
            "latency": {"all": self.lat["all"].to_json() if "all" in self.lat else None, "uncached": self.uncached.to_json()},
            "upstreams": {k: {**{f: v[f] for f in ("role", "sent", "ok", "err")}, "proto": dict(v["proto"]), "errors": dict(v["errors"]), "rcodes": dict(v["rcodes"]), "latency": v["lat"].to_json()} for k, v in sorted(self.ups.items())},
            "h3_fallback": dict(self.h3_fallback),
            "diag": dict(self.diag),
        }

    def role(self, src: str) -> str:
        return "-" if src in ("cache", "error", "unknown") else self.roles.get(src, "other")


def short(lbl: str) -> str:
    return re.sub(r"^https://", "", lbl)


def fmt_ms(v) -> str:
    return "-" if v is None else (f"{v:.1f}" if v < 100 else f"{v:.0f}")


def pct_str(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "-"


def table(rows: list, header: list) -> str:
    cells = [header] + [[str(c) for c in r] for r in rows]
    w = [max(len(r[i]) for r in cells) for i in range(len(header))]
    out = []
    for n, r in enumerate(cells):
        out.append("  ".join(c.ljust(w[i]) if i == 0 else c.rjust(w[i]) for i, c in enumerate(r)).rstrip())
        if n == 0:
            out.append("  ".join("-" * x for x in w))
    return "\n".join(out)


def print_report(m: Merged) -> None:
    j = m.to_json()
    print(f"Period   {m.first} .. {m.last}  ({m.records} intervals, {m.seconds / 3600:.1f} h covered)")
    print(f"Queries  {m.queries:,}  ({j['qps'] or 0:.2f} qps avg), max {m.clients_max} plain-DNS client IPs per interval (DoH clients are not identifiable)")
    cached = m.answered.get("cache", 0)
    answered = sum(m.answered.values())
    print(f"Cache    {pct_str(cached, answered)} of answered queries")
    print("Rcode    " + ", ".join(f"{k} {pct_str(v, sum(m.rcode.values()))}" for k, v in m.rcode.most_common(6)))
    print("Qtype    " + ", ".join(f"{k} {pct_str(v, sum(m.qtype.values()))}" for k, v in m.qtype.most_common(6)))
    u = m.uncached
    if m.login_queries:
        part = "" if m.login_queries == m.queries else f" (of the {m.login_queries:,} queries with login counts)"
        print("Logins   " + ", ".join(f"{k} {pct_str(v, m.login_queries)}" for k, v in m.users.most_common(6)) + (f", no login {pct_str(m.anonymous, m.login_queries)}" if m.anonymous else "") + part)
    print(f"Latency  uncached end-to-end p50 {fmt_ms(u.pct(0.5))} / p90 {fmt_ms(u.pct(0.9))} / p99 {fmt_ms(u.pct(0.99))} ms (n={u.n:,})")
    print()
    print("Answered by (end-to-end latency, ms)")
    rows = []
    for src, n in m.answered.most_common():
        lat = m.lat.get(src)
        rows.append([short(src), m.role(src), f"{n:,}", pct_str(n, answered), fmt_ms(lat.pct(0.5)) if lat else "-", fmt_ms(lat.pct(0.9)) if lat else "-", fmt_ms(lat.pct(0.99)) if lat else "-"])
    print(table(rows, ["source", "role", "count", "share", "p50", "p90", "p99"]))
    print()
    how = {"exact": "exact (dnsproxy exchange duration)", "fifo": "approximate (send/response FIFO pairing)"}
    print("Upstream exchanges; latency " + " / ".join(how[k] for k in m.lat_methods) if m.lat_methods else "Upstream exchanges")
    rows = []
    for lbl, v in sorted(m.ups.items(), key=lambda kv: (kv[1]["role"] != "default", -kv[1]["sent"])):
        done = v["ok"] + v["err"]
        canceled = v["errors"].get("canceled", 0)
        h3 = v["proto"].get("udp", 0) if lbl.startswith(("https://", "h3://")) else None
        errs = ", ".join(f"{k}={c}" for k, c in v["errors"].most_common(3))
        known = sum(v["rcodes"].values())  # Go-era records carry no rcodes
        sf = v["rcodes"].get("SERVFAIL", 0)
        rows.append([short(lbl), v["role"], f"{v['sent']:,}", f"{v['ok']:,}", f"{v['err'] - canceled:,}", pct_str(v["err"] - canceled, done - canceled), f"{sf:,} ({pct_str(sf, known)})" if known else "-", "-" if h3 is None else pct_str(h3, v["sent"]), fmt_ms(v["lat"].pct(0.5)), fmt_ms(v["lat"].pct(0.9)), fmt_ms(v["lat"].pct(0.99)), errs])
    print(table(rows, ["upstream", "role", "sent", "ok", "err", "err%", "servfail", "h3", "p50", "p90", "p99", "errors"]))
    if any(v["errors"].get("canceled") for v in m.ups.values()):
        print("  err/err% exclude 'canceled' (parallel mode cancels the slower upstreams).")
    if any(v["rcodes"] for v in m.ups.values()):
        print("  servfail: SERVFAIL responses received from the upstream (counted even when another upstream answered first; Rust-era records only).")
    if m.h3_fallback:
        print("H3->H2 fallbacks: " + ", ".join(f"{k}={v}" for k, v in m.h3_fallback.items()))
    if m.diag:
        print("Diagnostics: " + ", ".join(f"{k}={v}" for k, v in sorted(m.diag.items())))


def print_grouped(groups: dict) -> None:
    rows = []
    for key, m in groups.items():
        answered = sum(m.answered.values())
        default_err = sum(v["err"] - v["errors"].get("canceled", 0) for v in m.ups.values() if v["role"] == "default")
        u = m.uncached
        rows.append([key, f"{m.queries:,}", pct_str(m.answered.get("cache", 0), answered), f"{m.rcode.get('SERVFAIL', 0):,}", fmt_ms(u.pct(0.5)), fmt_ms(u.pct(0.9)), fmt_ms(u.pct(0.99)), f"{default_err:,}"])
    print(table(rows, ["period", "queries", "cache", "servfail", "p50", "p90", "p99", "upstream err"]))
    print("  p50/p90/p99: uncached end-to-end ms; upstream err: default upstreams, excluding 'canceled'.")


def cmd_summary(a) -> int:
    d = Path(a.dir).expanduser()
    since = parse_since(a.since)
    total = Merged()
    groups: dict = {}
    for p in sorted(d.glob("????-??-??.jsonl")):
        if p.stem < since.strftime("%Y-%m-%d"):
            continue
        with p.open() as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    ts = datetime.fromisoformat(rec["ts"])
                except (ValueError, KeyError):
                    continue
                if ts < since:
                    continue
                total.add(rec)
                if a.group:
                    key = ts.strftime("%Y-%m-%d %H:00" if a.group == "hour" else "%Y-%m-%d")
                    groups.setdefault(key, Merged()).add(rec)
    if not total.records:
        print(f"no records in {d} since {since.isoformat(timespec='minutes')}")
        return 1
    if a.json:
        out = total.to_json()
        if a.group:
            out["groups"] = {k: g.to_json() for k, g in groups.items()}
        print(json.dumps(out, indent=2))
    elif a.group:
        print_grouped(groups)
    else:
        print_report(total)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="run dnsproxy as a child and aggregate its verbose log")
    r.add_argument("--dir", default=DEFAULT_DIR, help=f"stats directory (default {DEFAULT_DIR})")
    r.add_argument("--interval", type=int, default=300, help="seconds per record (default 300)")
    r.add_argument("--keep-days", type=int, default=30, help="delete daily files older than this (default 30)")
    r.add_argument("cmd", nargs=argparse.REMAINDER, help="-- dnsproxy command line (must include --verbose)")
    s = sub.add_parser("summary", help="print a report from the stats directory")
    s.add_argument("--dir", default=DEFAULT_DIR)
    s.add_argument("--since", default="24h", help="e.g. 30m, 24h, 7d or an ISO timestamp (default 24h)")
    s.add_argument("--group", choices=("hour", "day"), help="print one row per hour/day instead")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args()
    return cmd_run(a) if a.command == "run" else cmd_summary(a)


if __name__ == "__main__":
    sys.exit(main())
