# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1135 Network Share Discovery (SMB2 negotiation, signing, null session, share probe)."""
import os
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
port = np.parse_int(p.get("port"), 445, 1, 65535)
names = np.split_list(p.get("shares")) or None
probe = np.smb_probe(target, port, timeout=8.0)
shares = np.smb_shares(target, port, shares=names, timeout=8.0) if probe.get("null_session") else {}
print("T1135 target=%s dialect=%s signing_required=%s null_session=%s open_shares=%s" % (
    target, probe.get("dialect_name"), probe.get("signing_required"),
    probe.get("null_session"), shares.get("open_shares", [])))
np.emit({"target": target, "smb": probe, "shares": shares})
