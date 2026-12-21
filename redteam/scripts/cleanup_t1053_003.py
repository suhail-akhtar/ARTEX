# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (cleanup script).
"""Cleanup for T1053.003: remove the cron entry and heartbeat file."""
import os
import re
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
marker = re.sub(r"[^A-Za-z0-9_.-]", "-", np.marker(p))[:64]
heartbeat = "/tmp/artex-red-heartbeat-" + marker
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)
remote = "(crontab -l 2>/dev/null | grep -vF 'artex-red:%s#' | crontab -); rm -f '%s'; echo CLEANED" % (marker, heartbeat)
res = np.ssh_exec(target, port, username, password, remote, timeout=25.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
cleaned = bool(res.get("ok")) and "CLEANED" in (res.get("stdout") or "")
print("cleanup T1053.003 target=%s marker=%s cleaned=%s" % (target, marker, cleaned))
np.emit({"target": target, "marker": marker, "cleaned": cleaned, "heartbeat_path": heartbeat,
         "exit_code": res.get("exit_code"), "output": res.get("stdout", "")[:500],
         "error": res.get("error") or res.get("stderr", "")[:300]})
