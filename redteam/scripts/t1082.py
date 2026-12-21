# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1082 System Information Discovery (service banners, HTTP headers, TLS, SMB, RDP)."""
import os
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
ports = np.parse_ports(
    p.get("ports"),
    default=[22, 80, 443, 445, 3389, 8000, 8080, 8443, 3000, 5985, 11434],
    max_ports=64,
)
services = {}
for port in ports:
    entry = {}
    ok, ms, _ = np.tcp_probe(target, port, timeout=1.5)
    if not ok:
        continue
    entry["ms"] = ms
    if port == 445:
        entry["smb"] = np.smb_probe(target, port, timeout=6.0)
    elif port == 3389 or p.get("rdp") == "1":
        entry["rdp"] = np.rdp_probe(target, port, timeout=6.0)
    elif port == 22:
        banner = np.read_banner(target, port, timeout=2.5)
        if banner:
            entry["banner"] = banner
    else:
        tls = port in (443, 8443) or p.get("tls") == "1"
        if tls:
            entry["tls"] = np.tls_probe(target, port, timeout=5.0, check_versions=False)
        http = np.http_request(target, port, method="GET", path="/", timeout=6.0, tls=tls)
        if "error" not in http:
            headers = http.get("headers", {})
            entry["http"] = {
                "status": http.get("status"),
                "server": headers.get("server", ""),
                "powered_by": headers.get("x-powered-by", ""),
                "content_type": headers.get("content-type", ""),
                "body_bytes": http.get("bytes", 0),
            }
        else:
            banner = np.read_banner(target, port, timeout=2.0)
            if banner:
                entry["banner"] = banner
    services[str(port)] = entry
print("T1082 target=%s services=%s" % (target, ",".join(services.keys()) or "none"))
np.emit({"target": target, "services": services})
