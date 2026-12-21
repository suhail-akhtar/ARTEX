# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1499.004 Endpoint Denial of Service: Application/System Exploitation (bounded HTTP load)."""
import os
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
url = (p.get("url") or "").strip()
requests_n = np.parse_int(p.get("requests"), 30, 1, 200)
concurrency = np.parse_int(p.get("concurrency"), 5, 1, 20)
method = (p.get("method") or "GET").upper()
if method not in ("GET", "HEAD", "POST"):
    method = "GET"
timeout = np.parse_int(p.get("timeout_ms"), 8000, 500, 30000) / 1000.0
if not url:
    np.emit({"target": target, "ok": False, "error": "url is required"}, code=2)
u = urlparse(url)
if u.scheme not in ("http", "https") or not u.hostname:
    np.emit({"target": target, "ok": False, "error": "url must be an absolute http(s) URL"}, code=2)
port = u.port or (443 if u.scheme == "https" else 80)
path = u.path or "/"
if u.query:
    path += "?" + u.query


def one(_):
    body = b"artex-red-load-probe" if method == "POST" else None
    res = np.http_request(u.hostname, port, method=method, path=path, body=body, timeout=timeout,
                          tls=(u.scheme == "https"), host_header=u.hostname,
                          headers={"User-Agent": "ARTEX-Red Load"})
    return {"status": res.get("status", 0), "ms": res.get("ms") or 0.0, "error": res.get("error", "")}


start = time.monotonic()
with ThreadPoolExecutor(max_workers=concurrency) as pool:
    results = list(pool.map(one, range(requests_n)))
elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
status_counts = {}
for r in results:
    key = str(r["status"]) if r["status"] else "error"
    status_counts[key] = status_counts.get(key, 0) + 1
latencies = sorted(float(r["ms"]) for r in results if r["status"])
errors = sum(1 for r in results if not r["status"])


def pct(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round(q * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 1)


ok_count = sum(1 for r in results if r["status"] and 200 <= r["status"] < 400)
print("T1499.004 target=%s requests=%d ok=%d errors=%d elapsed_ms=%s p95=%s" % (
    target, requests_n, ok_count, errors, elapsed_ms, pct(latencies, 0.95)))
np.emit({"target": target, "url_host": u.hostname, "port": port, "method": method,
         "requests": requests_n, "concurrency": concurrency, "answered": len(latencies),
         "ok": ok_count, "errors": errors, "status_counts": status_counts, "elapsed_ms": elapsed_ms,
         "latency_ms": {"p50": pct(latencies, 0.50), "p95": pct(latencies, 0.95),
                        "max": round(latencies[-1], 1) if latencies else 0.0}})
