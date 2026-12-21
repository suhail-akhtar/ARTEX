# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1046 Network Service Discovery (TCP connect sweep)."""
import os
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
ports = np.parse_ports(p.get("ports"), default=np.COMMON_PORTS, max_ports=1024)
timeout_ms = np.parse_int(p.get("timeout_ms"), 1500, 200, 5000)
open_ports = np.scan_ports(target, ports, timeout=timeout_ms / 1000.0)
numbers = [item["port"] for item in open_ports]
print("T1046 target=%s probed=%d open=%d %s" % (target, len(ports), len(numbers), ",".join(map(str, numbers))))
np.emit({"target": target, "ports_probed": len(ports), "open_ports": numbers, "open": open_ports})
