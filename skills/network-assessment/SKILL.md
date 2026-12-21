---
name: network-assessment
description: Invoke this skill when assessing the security posture of an in-scope network host or range (ports, SMB, LDAP, Kerberos, RDP, TLS, HTTP, SNMP, forward proxies) and turning the result into evidence-bound findings.
---

# Network Security Assessment

Author: Suhail Akhtar — Enhancement: network-assessment skill and toolchain (structured host checks, no dependency beyond Python 3).

Assess one in-scope host with the bundled **read-only** tool (`scripts/netassess.py`), then use the worker's protocol tools for anything the script does not cover. Every finding you report must carry the command output that proves it.

---

## 1. Quick start (inside the task worker)

```bash
S="${SKILL_DIR:-/app/skills/network-assessment}"
python3 "$S/scripts/netassess.py" --target 10.10.0.16 > /workspace/netassess-10.10.0.16.json
```

When the worker has an egress proxy (`ALL_PROXY` is set to the per-task SOCKS5 proxy), the script tunnels all TCP through it automatically. Pass `--domain <fqdn>` for Kerberos username probing and `--proxy-probe-url <url-on-target>` to test for an unauthenticated forward proxy on 80/443. Add `--snmp` only when the task can send UDP directly (the proxy is TCP-only).

Useful flags:

| Flag | Meaning |
|---|---|
| `--ports` | Comma list or ranges (default: 44 common service ports) |
| `--timeout-ms` | Per-port connect timeout (default 1500) |
| `--domain`, `--usernames` | Kerberos realm and comma-separated candidate accounts for AS-REQ probing |
| `--proxy-probe-url` | URL the host's 80/443 listeners are asked to fetch (forward-proxy detection) |
| `--snmp` | SNMP v2c default-community check (UDP, direct path only) |

Output is JSON: `checks` (raw protocol responses) and `findings` (preliminary structured findings with `id`, `severity`, `title`, `evidence`, `remediation`). Keep the JSON file — it is your evidence artifact.

---

## 2. What the tool checks (all read-only)

| Check | Protocol probe | A finding comes from |
|---|---|---|
| Open TCP ports | connect sweep (bounded, concurrent) | exposes an unexpected service or management port |
| **SMB** | SMB2 NEGOTIATE (dialect, `SecurityMode`), anonymous NTLM session, IPC$/share tree connects | signing not required (NTLM relay), anonymous null session, anonymously readable shares |
| **LDAP** | anonymous bind + rootDSE read, unsigned simple bind with a nonexistent DN | `resultCode 49` = signing not enforced (cleartext simple bind accepted); `8` = enforced; anonymous account search lists users |
| **Kerberos** | AS-REQ per candidate username on TCP 88 | `KDC_ERR_PREAUTH_REQUIRED` / AS-REP = valid account → username enumeration |
| **RDP** | X.224 connection request offering RDP/SSL/NLA | server selects `RDP` or `SSL` → NLA not enforced |
| **TLS** | handshake + per-version probes + certificate metadata | TLS 1.0/1.1 accepted, certificate subject/issuer/SAN/expiry |
| **HTTP** | request + header analysis | Server/X-Powered-By version disclosure, missing security headers |
| **Forward proxy** | absolute-URI GET to the host's 80/443 | unauthenticated proxy behaviour |
| **SNMP** | v2c GET sysDescr/sysName with default communities | `public`/`private` answer |
| **SSH** | banner read | version disclosure |

Limitations to state when relevant: LDAPS (636) and 802.1X/wireless are not probed by the script; UDP probes need a direct path; `--proxy-probe-url` must point at a URL you are authorised to fetch.

---

## 3. Follow-up with the worker's installed tools

The worker image also ships these network tools; use them for deeper or authenticated work (record the exact command and raw output):

```bash
smbclient -L //10.10.0.16 -N                 # anonymous share list
smbclient //10.10.0.16/SHARE -N -c 'ls'      # browse a share
ldapsearch -x -H ldap://10.10.0.16 -s base -b '' '(objectClass=*)'   # rootDSE
ldapsearch -x -H ldap://10.10.0.16 -b 'DC=vdi,DC=local' '(objectClass=user)' sAMAccountName
nmap -sV -p- --script smb2-security-mode,ssl-enum-ciphers 10.10.0.16
hydra -L users.txt -P pass.txt ssh://10.10.0.16
ssh-audit 10.10.0.16
nuclei -u https://10.10.0.16 -tags smb,ldap,rdp,network -severity low,medium,high,critical
impacket-smbclient -no-pass //10.10.0.16/IPC$   # python3-impacket is installed
snmpwalk -v2c -c public 10.10.0.16             # if UDP is reachable
```

Remember the worker's `nmap` is a TCP-connect shim through the task proxy: do not use `-sS`, `-sU`, `-sV` or NSE scripts with it; use the real `/usr/bin/nmap` only for direct-path work, or the protocol tools above.

---

## 4. Evidence and report rules

1. Every finding carries **exact command output** (the `checks` JSON or tool output) — no claim without a fact. Bind tool output to the finding with `bind_finding_traffic` when capture is on.
2. Severity guide:
   - **High**: unauthenticated remote access to data or admin function (anonymous writable share, no-auth admin service).
   - **Medium**: relay/credential-exposure or unauthenticated enumeration with real impact (SMB signing not required, LDAP signing not enforced, null session, anonymous share list, admin proxy, unauthenticated admin API, SNMP default community).
   - **Low**: protocol hardening and information leaks (RDP NLA not enforced, Kerberos username enumeration, legacy TLS, anonymous rootDSE, security headers).
   - **Info**: confirmed-good controls or version disclosures.
3. Do not report negative results as findings; list them as checked controls in the report (`checks` already contains them).
4. Stay inside the authorised scope: only targets approved by the task scope/target gate; read-only probes unless the rules of engagement allow more.
5. Prefer high-signal evidence over volume; record coverage with `record_coverage` when your task tracks coverage.
