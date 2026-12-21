# Author: Suhail Akhtar — Enhancement: ARTEX Red execution layer (technique script).
"""T1087.002 Domain Account Discovery (LDAP rootDSE + Kerberos AS-REQ user probing)."""
import os
import netprobe as np

target = os.environ.get("RED_TARGET", "").strip()
p = np.params()
ldap_port = np.parse_int(p.get("ldap_port"), 389, 1, 65535)
kdc_port = np.parse_int(p.get("kdc_port"), 88, 1, 65535)
ldap = np.ldap_probe(target, ldap_port, timeout=8.0)

domain = (p.get("domain") or "").strip().lower()
rootdse = ldap.get("rootdse") or {}
naming = (rootdse.get("defaultnamingcontext") or [""])[0]
if not domain and naming:
    domain = ".".join(part.split("=", 1)[1] for part in naming.split(",") if part.lower().startswith("dc=")).lower()

kerb = {"skipped": True, "reason": "no domain"}
if domain:
    names = np.split_list(p.get("usernames"))
    if not names:
        names = ["administrator", "admin", "user", "test", "guest", "krbtgt", "svc",
                 "backup", "operator", "vdi", "helpdesk", "domainadmin"]
    names = names[:100]
    tcp_ok, _, _ = np.tcp_probe(target, kdc_port, timeout=2.0)
    if not tcp_ok:
        kerb = {"skipped": True, "reason": "KDC port not reachable", "port": kdc_port, "realm": domain.upper()}
    else:
        kerb = np.kerberos_enumerate(target, domain, names, port=kdc_port, timeout=6.0)
print("T1087.002 target=%s domain=%s ldap_bind_rc=%s valid_accounts=%s" % (
    target, domain or "-", ldap.get("anonymous_bind_rc"), kerb.get("valid_count", 0)))
np.emit({"target": target, "domain": domain, "ldap": ldap, "kerberos": kerb})
