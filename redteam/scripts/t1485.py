# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1485 Data Destruction (destroy a canary file on the target over SSH)."""
import os
import re
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
marker = re.sub(r"[^A-Za-z0-9_.-]", "-", np.marker(p))[:64]
path = (p.get("path") or "/tmp/artex-red-canary-%s.txt" % marker).strip()
if not np.valid_tmp_path(path):
    np.emit({"target": target, "ok": False, "error": "path must be a safe absolute path under /tmp (no '..')"}, code=2)
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)

remote = ("printf 'artex-red canary %s' > '%s' && wc -c < '%s' && rm -f '%s' && "
          "{ test ! -e '%s' && echo DESTROYED || echo STILL_PRESENT; }") % (marker, path, path, path, path)
res = np.ssh_exec(target, port, username, password, remote, timeout=25.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
out = res.get("stdout") or ""
print("T1485 target=%s path=%s destroyed=%s" % (target, path, "DESTROYED" in out))
np.emit({"target": target, "username": username, "marker": marker, "path": path,
         "created": bool(res.get("ok")), "destroyed": "DESTROYED" in out,
         "exit_code": res.get("exit_code"), "output": out[:500],
         "error": res.get("error") or res.get("stderr", "")[:300]})
