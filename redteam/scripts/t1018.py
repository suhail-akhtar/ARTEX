# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1018 Remote System Discovery (liveness probes + reverse DNS).

Enhancement (Author: Suhail Akhtar): when the executor supplies RED_HOSTS (a
newline-separated list of hosts already expanded from a cidr and re-validated
against the rules of engagement in Go — redteam.RoE.ExpandScopedHosts), this
script sweeps every host concurrently and returns an alive-host map, instead of
probing only the single RED_TARGET. The script NEVER expands a CIDR or decides
scope itself: it sweeps exactly the hosts it is handed. Without RED_HOSTS it
behaves exactly as before (single-host liveness + PTR).
"""
import os
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
ports = np.parse_ports(p.get("ports"), default=[22, 80, 443, 445, 3389, 5985, 5986, 139, 135], max_ports=64)

# RED_HOSTS is the authorized fan-out set (already scope-checked in Go). When it
# is absent or empty, sweep the single action target as before.
raw_hosts = os.environ.get("RED_HOSTS", "")
hosts = [h.strip() for h in raw_hosts.split("\n") if h.strip()]
if not hosts:
    hosts = [target]


def ptr(host):
    try:
        return socket.gethostbyaddr(host)[0]
    except Exception:  # noqa: BLE001 - no PTR record is a normal answer
        return ""


def probe_host(host):
    open_ports = [item["port"] for item in np.scan_ports(host, ports, timeout=1.5)]
    return {
        "host": host,
        "reachable": bool(open_ports),
        "open_ports": open_ports,
        "reverse_dns": ptr(host),
    }


results = []
lock = threading.Lock()


def worker(host):
    r = probe_host(host)
    with lock:
        results.append(r)


# Fan out across hosts; each host's own port scan is also concurrent internally.
# Keep the host-level pool modest so a /24 sweep stays well-behaved.
with ThreadPoolExecutor(max_workers=max(1, min(16, len(hosts)))) as pool:
    list(pool.map(worker, hosts))

results.sort(key=lambda r: r["host"])
alive = [r for r in results if r["reachable"]]

if len(hosts) == 1:
    # Single-host mode: preserve the original flat evidence shape so existing
    # consumers and tests keep working.
    r = results[0]
    print("T1018 target=%s reachable=%s open=%s ptr=%s" % (
        r["host"], r["reachable"], r["open_ports"], r["reverse_dns"] or "-"))
    np.emit({"target": r["host"], "reachable": r["reachable"], "open_ports": r["open_ports"],
             "reverse_dns": r["reverse_dns"], "ports_probed": len(ports)})
else:
    print("T1018 swept=%d alive=%d ports_probed=%d" % (len(hosts), len(alive), len(ports)))
    np.emit({
        "target": target,
        "swept": len(hosts),
        "alive": len(alive),
        "alive_hosts": [r["host"] for r in alive],
        "hosts": results,
        "ports_probed": len(ports),
    })
