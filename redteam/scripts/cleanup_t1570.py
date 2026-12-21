# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (cleanup script).
"""Cleanup for T1570: remove the transferred file."""
import os
import re
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
marker = re.sub(r"[^A-Za-z0-9_.-]", "-", np.marker(p))[:64]
dest = (p.get("dest_path") or "/tmp/artex-red-transfer-%s.txt" % marker).strip()
if not np.valid_tmp_path(dest):
    np.emit({"target": target, "ok": False, "error": "dest_path must be a safe absolute path under /tmp (no '..')"}, code=2)
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)
res = np.ssh_exec(target, port, username, password, "rm -f '%s' && echo CLEANED" % dest, timeout=20.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
cleaned = bool(res.get("ok")) and "CLEANED" in (res.get("stdout") or "")
print("cleanup T1570 target=%s dest=%s cleaned=%s" % (target, dest, cleaned))
np.emit({"target": target, "marker": marker, "dest_path": dest, "cleaned": cleaned,
         "exit_code": res.get("exit_code"), "output": res.get("stdout", "")[:500],
         "error": res.get("error") or res.get("stderr", "")[:300]})
