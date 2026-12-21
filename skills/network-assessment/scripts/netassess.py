#!/usr/bin/env python3
"""Network security assessment CLI (pure Python 3 standard library).

Author: Suhail Akhtar — Enhancement: network-assessment skill and toolchain.

Runs a structured, read-only assessment of one in-scope host and prints a JSON
report with checks and preliminary findings. TCP goes direct, or through the
SOCKS5 proxy named by RED_PROXY / NETASSESS_PROXY / ALL_PROXY (the per-task
egress proxy inside an ARTEX worker container).

Usage:
  python3 netassess.py --target 10.10.0.16
  python3 netassess.py --target 10.10.0.16 --domain vdi.local --usernames administrator,svc
  python3 netassess.py --target 10.10.0.73 --proxy-probe-url http://10.10.0.73:3000/
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netprobe as np  # noqa: E402

COMMON_SEVERITY = {"high": 3, "medium": 2, "low": 1, "info": 0}


def finding(fid, severity, title, evidence, remediation):
    return {"id": fid, "severity": severity, "title": title, "evidence": evidence, "remediation": remediation}


def assess(args):
    target = args.target.strip()
    checks = {}
    findings = []

    ports = np.parse_ports(args.ports, default=np.COMMON_PORTS, max_ports=1024)
    open_items = np.scan_ports(target, ports, timeout=args.timeout_ms / 1000.0, workers=args.workers)
    open_ports = [item["port"] for item in open_items]
    checks["ports"] = {"probed": len(ports), "open_ports": open_ports, "open": open_items}

    # --- SMB -----------------------------------------------------------------
    if 445 in open_ports:
        smb = np.smb_probe(target, 445, timeout=args.timeout)
        checks["smb"] = smb
        if smb.get("signing_required") is False:
            ev = "SecurityMode=%s signing_enabled=%s signing_required=False dialect=%s" % (
                smb.get("security_mode"), smb.get("signing_enabled"), smb.get("dialect_name"))
            findings.append(finding(
                "smb_signing_not_required", "medium",
                "SMB signing is not required on %s (NTLM relay exposure)" % target, ev,
                "Require SMB signing on the host (Windows: Set-SmbServerConfiguration -RequireSecuritySignature $true -Force)."))
        elif smb.get("signing_required") is None and not smb.get("error"):
            findings.append(finding(
                "smb_signing_unknown", "info", "SMB signing state could not be determined on %s" % target,
                str(smb), "Re-check with the smbclient/nmap smb2-security-mode script."))
        if smb.get("dialect_name") in ("2.0.2", "2.1"):
            findings.append(finding(
                "smb_legacy_dialect", "low", "SMB negotiated legacy dialect %s on %s" % (smb.get("dialect_name"), target),
                "dialect=%s" % smb.get("dialect_name"), "Disable SMB1 and prefer SMB 3.x dialects."))
        if smb.get("null_session"):
            shares = np.smb_shares(target, 445, timeout=args.timeout)
            checks["smb_shares"] = shares
            if smb.get("ipc_share"):
                findings.append(finding(
                    "smb_null_session", "medium",
                    "Anonymous SMB null session allowed on %s (%s)" % (target, ", ".join(shares.get("open_shares") or ["IPC$"])),
                    "session_status=%s ipc_status=%s open_shares=%s" % (
                        smb.get("session_status"), smb.get("ipc_status"), shares.get("open_shares")),
                    "Restrict anonymous access (RestrictNullSessAccess=1 / restrict anonymous) and disable guest logons."))
            extra = [s for s in (shares.get("open_shares") or []) if s.upper() != "IPC$"]
            if extra:
                findings.append(finding(
                    "smb_anonymous_shares", "medium", "Shares readable without credentials on %s: %s" % (target, ", ".join(extra)),
                    json.dumps(shares.get("shares")), "Require authentication on every SMB share."))

    # --- LDAP ----------------------------------------------------------------
    ldap_port = args.ldap_port if args.ldap_port in open_ports else (389 if 389 in open_ports else None)
    domain = (args.domain or "").strip().lower()
    if ldap_port:
        ldap = np.ldap_probe(target, ldap_port, timeout=args.timeout)
        checks["ldap"] = ldap
        if ldap.get("anonymous_bind_rc") == 0:
            findings.append(finding(
                "ldap_anonymous_rootdse", "low",
                "LDAP rootDSE readable anonymously on %s" % target,
                "anonymous_bind_rc=0 naming_context=%s" % ((ldap.get("rootdse") or {}).get("defaultnamingcontext") or []),
                "Disable anonymous LDAP binds if not needed by applications."))
        if ldap.get("signing_enforced") is False:
            findings.append(finding(
                "ldap_signing_not_enforced", "medium",
                "LDAP signing not enforced on %s (unsigned simple bind accepted)" % target,
                "nonexistent-DN simple bind resultCode=%s (8=strongerAuthRequired, 49=invalidCredentials)" % ldap.get("simple_bind_rc"),
                "Enforce LDAP signing (Domain controller: LDAP server signing requirements = Require signing) and LDAPS."))
        search = ldap.get("anonymous_search") or {}
        if isinstance(search, dict) and search.get("count", 0) > 0:
            findings.append(finding(
                "ldap_anonymous_user_enum", "medium",
                "Anonymous LDAP search lists %d accounts on %s" % (search["count"], target),
                "count=%s sample=%s" % (search.get("count"), search.get("sample")),
                "Disable anonymous LDAP search (dsheuristics ANONYMOUS SEARCH / deny anonymous access)."))
        if not domain:
            nc = (ldap.get("rootdse") or {}).get("defaultnamingcontext") or []
            if nc:
                domain = ".".join(p.split("=", 1)[1] for p in nc[0].split(",") if p.lower().startswith("dc=")).lower()

    # --- Kerberos username probing -------------------------------------------
    if 88 in open_ports:
        if not domain:
            domain = (args.domain or "").strip().lower()
        if domain:
            names = np.split_list(args.usernames) or ["administrator", "admin", "svc", "backup", "krbtgt", "user", "test"]
            kerb = np.kerberos_enumerate(target, domain, names[:100], timeout=args.timeout)
            checks["kerberos"] = kerb
            if kerb.get("valid_count", 0) > 0:
                findings.append(finding(
                    "kerberos_user_enum", "low",
                    "Kerberos AS-REQ probes enumerate %d valid %s accounts on %s" % (kerb["valid_count"], domain.upper(), target),
                    "valid=%s" % kerb.get("valid"), "Enable pre-authentication auditing and reduce account enumeration signals (e.g. generic error responses); monitor AS-REQ bursts."))
        else:
            checks["kerberos"] = {"skipped": True, "reason": "domain unknown (pass --domain)"}

    # --- RDP -----------------------------------------------------------------
    if 3389 in open_ports:
        rdp = np.rdp_probe(target, 3389, timeout=args.timeout)
        checks["rdp"] = rdp
        if rdp.get("nla") == "not_enforced":
            findings.append(finding(
                "rdp_nla_not_enforced", "low",
                "RDP NLA not enforced on %s (server selected %s even when NLA was offered)" % (target, rdp.get("selected_name")),
                "offered=RDP|SSL|HYBRID selectedProtocol=%s (%s); rdp_only=%s" % (
                    rdp.get("selected_protocol"), rdp.get("selected_name"), json.dumps(rdp.get("rdp_only"))),
                "Require Network Level Authentication (Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1)."))
        elif rdp.get("nla") == "optional":
            findings.append(finding(
                "rdp_nla_optional", "low",
                "RDP NLA is offered but not enforced on %s (Standard RDP security also accepted)" % target,
                "offered=HYBRID selectedProtocol=%s; RDP-only request selectedProtocol=%s" % (
                    rdp.get("selected_protocol"), (rdp.get("rdp_only") or {}).get("selected_protocol")),
                "Require NLA (UserAuthentication=1) and disable standard RDP security."))
        elif rdp.get("nla") == "required":
            findings.append(finding(
                "rdp_nla_enforced", "info", "RDP NLA is enforced on %s" % target,
                "selectedProtocol=%s" % rdp.get("selected_protocol"), "No action; NLA is required."))

    # --- TLS and HTTP --------------------------------------------------------
    tls_ports = [p for p in (443, 8443) if p in open_ports]
    tls_checks = {}
    for p in tls_ports:
        tls = np.tls_probe(target, p, timeout=args.timeout)
        tls_checks[str(p)] = tls
        versions = tls.get("versions") or {}
        legacy = [v for v in ("TLSv1.0", "TLSv1.1") if versions.get(v)]
        if legacy:
            findings.append(finding(
                "tls_legacy_protocol", "low", "Legacy TLS versions accepted on %s:%d (%s)" % (target, p, ", ".join(legacy)),
                json.dumps(versions), "Disable TLS 1.0 and 1.1; require TLS 1.2+."))
    if tls_checks:
        checks["tls"] = tls_checks

    http_ports = [p for p in (80, 3000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 11434) if p in open_ports]
    https_ports = [p for p in (443, 8443) if p in open_ports]
    http_checks = {}
    for p in http_ports + https_ports:
        res = np.http_request(target, p, timeout=args.timeout, tls=p in https_ports)
        if "error" in res:
            http_checks[str(p)] = {"error": res["error"]}
            continue
        headers = res.get("headers", {})
        missing = [h for h in ("strict-transport-security", "x-content-type-options", "x-frame-options", "content-security-policy")
                   if h not in headers]
        entry = {"status": res.get("status"), "server": headers.get("server", ""),
                 "powered_by": headers.get("x-powered-by", ""), "bytes": res.get("bytes"),
                 "missing_security_headers": missing if p in https_ports + [80] else []}
        http_checks[str(p)] = entry
        if entry["server"] or entry["powered_by"]:
            findings.append(finding(
                "http_version_disclosure", "info",
                "HTTP banner on %s:%d discloses software versions (%s)" % (
                    target, p, ", ".join(x for x in (entry["server"], entry["powered_by"]) if x)),
                "server=%s x-powered-by=%s" % (entry["server"], entry["powered_by"]),
                "Suppress Server and X-Powered-By headers."))
        if p in https_ports and len(missing) >= 3:
            findings.append(finding(
                "http_security_headers", "low",
                "Missing HTTP security headers on %s:%d (%s)" % (target, p, ", ".join(missing)),
                "status=%s" % entry["status"],
                "Send HSTS, X-Content-Type-Options, X-Frame-Options and a Content-Security-Policy."))
    if http_checks:
        checks["http"] = http_checks

    # --- HTTP forward proxy ---------------------------------------------------
    if args.proxy_probe_url:
        proxy_results = {}
        for p in [x for x in (80, 443) if x in open_ports]:
            res = np.http_forward_proxy_probe(target, p, args.proxy_probe_url, timeout=args.timeout, tls=(p == 443))
            proxy_results[str(p)] = res
            if res.get("is_proxy"):
                findings.append(finding(
                    "http_forward_proxy", "medium",
                    "Unauthenticated HTTP forward proxy on %s:%d" % (target, p),
                    "status=%s body=%s" % (res.get("status"), (res.get("body_preview") or "")[:80]),
                    "Require proxy authentication or restrict who may use the listener."))
        if proxy_results:
            checks["forward_proxy"] = proxy_results

    # --- SNMP (UDP, direct path only) -----------------------------------------
    if args.snmp and not np.proxy_from_env():
        snmp_results = {}
        for community in ("public", "private", "community"):
            try:
                vals = np.snmp_get(target, community, timeout=1.5)
                snmp_results[community] = vals
            except Exception:  # noqa: BLE001 - no answer is a normal result
                continue
        if snmp_results:
            checks["snmp"] = snmp_results
            findings.append(finding(
                "snmp_default_community", "medium",
                "SNMP answers to default community string(s) on %s: %s" % (target, ", ".join(snmp_results)),
                json.dumps(snmp_results)[:400],
                "Use SNMPv3 (authPriv) or a non-default community with ACLs."))

    # --- Service banners ------------------------------------------------------
    if 22 in open_ports:
        banner = np.read_banner(target, 22, timeout=2.5)
        if banner:
            checks["ssh_banner"] = banner
    if not open_ports:
        findings.append(finding("no_open_ports", "info", "No common service ports reachable on %s" % target,
                                "probed=%d" % len(ports), "Confirm the host is up and the port list includes its services."))

    findings.sort(key=lambda f: (-COMMON_SEVERITY.get(f["severity"], 0), f["id"]))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "tool": "artex-network-assessment",
        "version": "1.0",
        "target": target,
        "proxy": ("%s:%d" % np.proxy_from_env()) if np.proxy_from_env() else "",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": {"open_ports": open_ports, "finding_counts": counts, "findings": len(findings)},
        "checks": checks,
        "findings": findings,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="ARTEX network security assessment (read-only)")
    ap.add_argument("--target", required=True, help="in-scope IP address or hostname")
    ap.add_argument("--ports", default="", help="comma-separated ports/ranges (default: common service ports)")
    ap.add_argument("--timeout-ms", type=int, default=1500, help="per-port connect timeout in ms (default 1500)")
    ap.add_argument("--timeout", type=float, default=8.0, help="protocol probe timeout in seconds (default 8)")
    ap.add_argument("--workers", type=int, default=32, help="concurrent port-scan workers (default 32)")
    ap.add_argument("--domain", default="", help="Kerberos realm / DNS domain for AS-REQ probing")
    ap.add_argument("--usernames", default="", help="comma-separated usernames for Kerberos AS-REQ probing")
    ap.add_argument("--ldap-port", type=int, default=389, help="LDAP port when discovered open (default 389)")
    ap.add_argument("--proxy-probe-url", default="", help="URL to ask host:80/443 to fetch (HTTP forward-proxy test)")
    ap.add_argument("--snmp", action="store_true", help="probe SNMP v2c default communities (UDP; direct path only)")
    args = ap.parse_args(argv)
    report = assess(args)
    print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True, default=str))


if __name__ == "__main__":
    main()
