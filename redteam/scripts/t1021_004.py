# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1021.004 Remote Services: SSH (run one command with provided credentials)."""
import os
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
command = (p.get("command") or "id; hostname; uname -a").strip()
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)
res = np.ssh_exec(target, port, username, password, command, timeout=25.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
print("T1021.004 target=%s user=%s exit=%s" % (target, username, res.get("exit_code")))
np.emit({"target": target, "username": username, "port": port, "command": command,
         "ok": bool(res.get("ok")), "exit_code": res.get("exit_code"),
         "stdout": res.get("stdout", "")[:3000], "stderr": res.get("stderr", "")[:500],
         "error": res.get("error", "")})
