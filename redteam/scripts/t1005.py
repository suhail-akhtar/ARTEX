# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1005 Data from Local System (read a bounded file over SSH)."""
import hashlib
import os
import re
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
path = (p.get("path") or "/etc/hostname").strip()
if not re.match(r"^/[A-Za-z0-9._/-]{1,200}$", path):
    np.emit({"target": target, "ok": False, "error": "path must be an absolute path without spaces"}, code=2)
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)

res = np.ssh_exec(target, port, username, password, "cat -- '%s' | head -c 4096" % path, timeout=20.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
data = res.get("stdout") or ""
print("T1005 target=%s path=%s bytes=%d" % (target, path, len(data.encode("utf-8"))))
np.emit({"target": target, "username": username, "path": path, "ok": bool(res.get("ok")),
         "bytes": len(data.encode("utf-8")), "sha256": hashlib.sha256(data.encode("utf-8")).hexdigest(),
         "preview": data[:200], "exit_code": res.get("exit_code"),
         "error": res.get("error") or res.get("stderr", "")[:300]})
