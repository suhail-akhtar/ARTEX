# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1053.003 Scheduled Task/Job: Cron (persistence; undone by cleanup_t1053_003.py)."""
import os
import re
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
username = (p.get("username") or "").strip()
password = p.get("password") or ""
port = np.parse_int(p.get("port"), 22, 1, 65535)
marker = re.sub(r"[^A-Za-z0-9_.-]", "-", np.marker(p))[:64]
cron_spec = (p.get("cron_spec") or "* * * * *").strip()
if not re.match(r"^[0-9*,/\- ]{5,60}$", cron_spec) or len(cron_spec.split()) != 5:
    np.emit({"target": target, "ok": False, "error": "cron_spec must be five cron fields"}, code=2)
if not username or not password:
    np.emit({"target": target, "ok": False, "error": "username and password are required"}, code=2)

heartbeat = "/tmp/artex-red-heartbeat-" + marker
# The trailing '#' keeps the tag from matching a longer marker (artex-red-1 vs
# artex-red-12); markers cannot contain '#'.
tag = "artex-red:%s#" % marker
line = "%s /bin/echo %s >> %s # %s" % (cron_spec, marker, heartbeat, tag)
remote = "(crontab -l 2>/dev/null | grep -vF '%s'; echo '%s') | crontab - && crontab -l | grep -F '%s' && echo INSTALLED" % (
    tag, line, tag)
res = np.ssh_exec(target, port, username, password, remote, timeout=25.0)
if res.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": res.get("error", "ssh tool missing")}, code=1)
installed = bool(res.get("ok")) and "INSTALLED" in (res.get("stdout") or "")
print("T1053.003 target=%s marker=%s installed=%s" % (target, marker, installed))
np.emit({"target": target, "username": username, "marker": marker, "cron_spec": cron_spec,
         "cron_line": line, "heartbeat_path": heartbeat, "installed": installed,
         "exit_code": res.get("exit_code"), "output": res.get("stdout", "")[:1000],
         "error": res.get("error") or res.get("stderr", "")[:300]})
