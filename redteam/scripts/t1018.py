# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1018 Remote System Discovery (liveness probes + reverse DNS)."""
import os
import socket
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
ports = np.parse_ports(p.get("ports"), default=[22, 80, 443, 445, 3389, 5985, 5986, 139, 135], max_ports=64)
open_ports = [item["port"] for item in np.scan_ports(target, ports, timeout=1.5)]
name = ""
try:
    name = socket.gethostbyaddr(target)[0]
except Exception:  # noqa: BLE001 - no PTR record is a normal answer
    name = ""
print("T1018 target=%s reachable=%s open=%s ptr=%s" % (target, bool(open_ports), open_ports, name or "-"))
np.emit({"target": target, "reachable": bool(open_ports), "open_ports": open_ports,
         "reverse_dns": name, "ports_probed": len(ports)})
