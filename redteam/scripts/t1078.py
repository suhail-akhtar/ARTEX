# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1078 Valid Accounts (single SSH password validation)."""
import os
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
# Fixed harmless validation command: T1078 is R1 (auto-allowed) and must not
# offer the arbitrary remote command execution of T1021.004 (R2).
command = "id"
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)
res = np.ssh_exec(target, port, username, password, command, timeout=20.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
ok = bool(res.get("ok"))
print("T1078 target=%s user=%s authenticated=%s" % (target, username, ok))
np.emit({"target": target, "username": username, "port": port, "authenticated": ok,
         "exit_code": res.get("exit_code"), "output": res.get("stdout", "")[:500],
         "error": res.get("error") or res.get("stderr", "")[:300]})
