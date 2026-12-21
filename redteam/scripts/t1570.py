# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1570 Lateral Tool Transfer (copy a synthetic file to the target over SCP)."""
import hashlib
import os
import re
import tempfile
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

content = ("ARTEX-RED transfer marker=%s action=%s\n" % (marker, np.action_id() or "local")).encode("utf-8")
digest = hashlib.sha256(content).hexdigest()
fd, local_path = tempfile.mkstemp(prefix="artex-red-src-", suffix=".txt")
try:
    with os.fdopen(fd, "wb") as fh:
        fh.write(content)
    copy = np.scp_copy(target, port, username, password, local_path, dest, timeout=30.0)
finally:
    try:
        os.unlink(local_path)
    except OSError:
        pass
if copy.get("tool_missing"):
    np.emit({"target": target, "ok": False, "error": copy.get("error", "ssh tool missing")}, code=1)
verified = False
remote_digest = ""
if copy.get("ok"):
    check = np.ssh_exec(target, port, username, password, "sha256sum -- '%s'" % dest, timeout=20.0)
    if check.get("ok"):
        remote_digest = (check.get("stdout") or "").split()[0] if check.get("stdout") else ""
        verified = remote_digest.lower() == digest
print("T1570 target=%s dest=%s copied=%s verified=%s" % (target, dest, bool(copy.get("ok")), verified))
np.emit({"target": target, "username": username, "marker": marker, "dest_path": dest,
         "bytes": len(content), "sha256": digest, "copied": bool(copy.get("ok")),
         "verified": verified, "remote_sha256": remote_digest,
         "error": copy.get("error") or copy.get("stderr", "")[:300]})
