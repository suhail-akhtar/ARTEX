# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1071.001 Application Layer Protocol: Web Protocols (HTTP beacon over a URL)."""
import os
import re
import time
from urllib.parse import urlparse
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
url = (p.get("url") or "").strip()
count = np.parse_int(p.get("count"), 3, 1, 20)
interval_ms = np.parse_int(p.get("interval_ms"), 300, 0, 5000)
marker = re.sub(r"[^A-Za-z0-9_.-]", "-", np.marker(p))[:64]
if not url:
    np.emit({"target": target, "ok": False, "error": "url is required"}, code=2)
u = urlparse(url)
if u.scheme not in ("http", "https") or not u.hostname:
    np.emit({"target": target, "ok": False, "error": "url must be an absolute http(s) URL"}, code=2)
port = u.port or (443 if u.scheme == "https" else 80)
path = u.path or "/"
if u.query:
    path += "?" + u.query
results = []
for i in range(count):
    res = np.http_request(u.hostname, port, method="GET", path=path, timeout=8.0,
                          tls=(u.scheme == "https"),
                          host_header=u.hostname,
                          headers={"User-Agent": "Mozilla/5.0 (ARTEX-Red C2)", "X-ArtEx-Session": "%s-%d" % (marker, i)})
    results.append({"seq": i, "status": res.get("status", 0), "ms": res.get("ms"),
                    "bytes": res.get("bytes", 0), "error": res.get("error", "")})
    if i + 1 < count and interval_ms:
        time.sleep(interval_ms / 1000.0)
ok_count = sum(1 for r in results if r.get("status"))
print("T1071.001 target=%s host=%s beacons=%d answered=%d" % (target, u.hostname, count, ok_count))
np.emit({"target": target, "url_host": u.hostname, "port": port, "count": count,
         "interval_ms": interval_ms, "answered": ok_count, "results": results})
