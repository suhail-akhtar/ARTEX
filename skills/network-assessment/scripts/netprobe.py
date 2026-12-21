"""ARTEX Red network probe library (Python 3 standard library only).

Author: Suhail Akhtar — Enhancement: authorized adversary-emulation execution
layer and network-assessment toolchain.

Used by the embedded Red technique scripts (redteam/scripts/*.py) and by the
network-assessment skill. The skill ships a byte-identical copy at
skills/network-assessment/scripts/netprobe.py; TestNetprobeLibraryIsShared
fails if the two drift apart.

Every probe is read-only unless a technique script says otherwise. Connections
go direct by default; set RED_PROXY / NETASSESS_PROXY / ALL_PROXY to a SOCKS5
proxy (for example the per-task egress proxy inside a worker container) to
tunnel TCP through it.
"""

import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

RESULT_PREFIX = "RED_RESULT: "

# Common TCP service ports (bounded list, 44 entries).
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445,
    514, 636, 993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432,
    5900, 5985, 5986, 6379, 7001, 8000, 8008, 8080, 8081, 8443, 8888,
    9000, 9090, 9200, 11211, 11434, 27017,
]

SMB2_DIALECTS = {
    0x0202: "2.0.2",
    0x0210: "2.1",
    0x0300: "3.0",
    0x0302: "3.0.2",
    0x0311: "3.1.1",
}

RDP_PROTOCOLS = {
    0: "RDP (standard security)",
    1: "SSL/TLS",
    2: "HYBRID (NLA)",
    8: "HYBRID_EX (NLA)",
    4: "RDSTLS",
}


# ---------------------------------------------------------------------------
# Configuration, parameters and result emission
# ---------------------------------------------------------------------------

def valid_tmp_path(path, max_len=200):
    """A safe absolute path under /tmp: no '..' segments, no duplicate slashes
    and only [A-Za-z0-9._/-] characters. Used by the techniques that write or
    remove files on the target, so they always stay inside /tmp."""
    path = path or ""
    if not path.startswith("/tmp/") or len(path) > max_len:
        return False
    if not re.match(r"^/tmp/[A-Za-z0-9._/-]+$", path):
        return False
    if "//" in path or path.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/")[2:])


def params():
    """Return the technique parameters passed by the executor (RED_PARAMS JSON)."""
    raw = os.environ.get("RED_PARAMS", "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in data.items()}


def action_id():
    return os.environ.get("RED_ACTION_ID", "").strip()


def marker(p):
    """Deterministic per-action marker, so a cleanup script can find what the
    attack script created. An explicit marker param wins."""
    m = (p.get("marker") or "").strip()
    if m:
        return m
    aid = action_id()
    return "artex-red-" + (aid if aid else "local")


def emit(evidence, code=0):
    """Print the structured evidence line the executor parses, then exit."""
    print(RESULT_PREFIX + json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str))
    sys.stdout.flush()
    sys.exit(code)


def parse_int(value, default, low, high):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    if n < low:
        return low
    if n > high:
        return high
    return n


def split_list(value):
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def parse_ports(spec, default=None, max_ports=1024):
    """Parse "22,80,8000-8005" into a de-duplicated sorted port list."""
    default = default if default is not None else COMMON_PORTS
    text = (spec or "").strip()
    if not text:
        return list(default)
    ports = []
    seen = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError:
                continue
            if lo > hi:
                lo, hi = hi, lo
            hi = min(hi, 65535)
            for p in range(max(lo, 1), hi + 1):
                if p not in seen:
                    seen.add(p)
                    ports.append(p)
                if len(ports) >= max_ports:
                    return sorted(ports)
        else:
            try:
                p = int(part)
            except ValueError:
                continue
            if 1 <= p <= 65535 and p not in seen:
                seen.add(p)
                ports.append(p)
            if len(ports) >= max_ports:
                break
    return sorted(ports)


# ---------------------------------------------------------------------------
# TCP / SOCKS5 transport
# ---------------------------------------------------------------------------

def proxy_from_env():
    """Return (host, port) of a configured SOCKS5 proxy, or None."""
    raw = ""
    for key in ("RED_PROXY", "NETASSESS_PROXY", "ALL_PROXY", "all_proxy"):
        val = os.environ.get(key, "").strip()
        if val:
            raw = val
            break
    if not raw:
        return None
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.rstrip("/")
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    host, sep, port = raw.partition(":")
    if not sep or not host or not port.isdigit():
        return None
    return host, int(port)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("unexpected end of stream")
        buf += chunk
    return buf


def socks5_connect(proxy_host, proxy_port, host, port, timeout=8.0):
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            raise OSError("socks5: authentication method refused")
        try:
            ip = socket.inet_aton(host)
            req = b"\x05\x01\x00\x01" + ip + struct.pack(">H", port)
        except OSError:
            hb = host.encode("idna")
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port)
        s.sendall(req)
        head = _recv_exact(s, 4)
        if head[0] != 5 or head[1] != 0:
            raise OSError("socks5: connect failed (reply %d)" % head[1])
        atyp = head[3]
        if atyp == 1:
            _recv_exact(s, 4)
        elif atyp == 3:
            ln = _recv_exact(s, 1)[0]
            _recv_exact(s, ln)
        elif atyp == 4:
            _recv_exact(s, 16)
        else:
            raise OSError("socks5: unknown address type")
        _recv_exact(s, 2)
        return s
    except Exception:
        try:
            s.close()
        except OSError:
            pass
        raise


def connect(host, port, timeout=8.0):
    """Open a TCP connection directly or through the configured SOCKS5 proxy."""
    proxy = proxy_from_env()
    if proxy is not None:
        return socks5_connect(proxy[0], proxy[1], host, port, timeout=timeout)
    return socket.create_connection((host, int(port)), timeout=timeout)


def tcp_probe(host, port, timeout=1.5):
    """One TCP connect probe. Returns (open, latency_ms, error)."""
    start = time.monotonic()
    try:
        s = connect(host, port, timeout=timeout)
        s.close()
        return True, round((time.monotonic() - start) * 1000.0, 1), ""
    except Exception as exc:  # noqa: BLE001 - every failure is "not open"
        return False, round((time.monotonic() - start) * 1000.0, 1), type(exc).__name__


def scan_ports(host, ports, timeout=1.5, workers=32):
    """Concurrent TCP connect scan. Returns [{port, open=False|True, ms}] for open ports."""
    open_ports = []
    lock = threading.Lock()

    def probe(p):
        ok, ms, _ = tcp_probe(host, p, timeout=timeout)
        if ok:
            with lock:
                open_ports.append({"port": p, "ms": ms})

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports) or 1))) as pool:
        list(pool.map(probe, ports))
    open_ports.sort(key=lambda item: item["port"])
    return open_ports


def read_banner(host, port, timeout=2.5, payload=None, max_len=256):
    """Read the first bytes a service sends (optionally after a payload)."""
    try:
        s = connect(host, port, timeout=timeout)
        try:
            s.settimeout(timeout)
            if payload:
                s.sendall(payload)
            data = s.recv(max_len)
        finally:
            s.close()
    except Exception:  # noqa: BLE001 - no banner is a normal answer
        return ""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return text.strip(".")


# ---------------------------------------------------------------------------
# HTTP and TLS
# ---------------------------------------------------------------------------

def _recv_http(sock, timeout, max_body=65536):
    sock.settimeout(timeout)
    data = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and len(data) < max_body + 16384:
        try:
            chunk = sock.recv(8192)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        head, sep, body = data.partition(b"\r\n\r\n")
        if sep:
            lower = head.lower()
            length = None
            for line in lower.split(b"\r\n"):
                if line.startswith(b"content-length:"):
                    try:
                        length = int(line.split(b":", 1)[1].strip())
                    except ValueError:
                        length = None
            if length is not None and len(body) >= length:
                break
    return data


def parse_http_response(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = 0
    reason = ""
    if lines and lines[0].startswith(b"HTTP/"):
        parts = lines[0].decode("latin-1").split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
        if len(parts) >= 3:
            reason = parts[2]
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    return status, reason, headers, body


def http_request(host, port, method="GET", path="/", headers=None, body=None,
                 timeout=8.0, tls=False, host_header=None, max_body=65536,
                 absolute_url=None):
    """Send one HTTP/1.1 request over a raw socket and parse the response."""
    start = time.monotonic()
    try:
        sock = connect(host, port, timeout=timeout)
        try:
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host_header or host)
            target = absolute_url if absolute_url else path
            hdrs = {
                "Host": host_header or host,
                "User-Agent": "ARTEX-Red/1.0",
                "Accept": "*/*",
                "Connection": "close",
            }
            if headers:
                hdrs.update(headers)
            if body is not None:
                if isinstance(body, str):
                    body = body.encode("utf-8")
                hdrs.setdefault("Content-Length", str(len(body)))
            lines = ["%s %s HTTP/1.1" % (method.upper(), target)]
            for k, v in hdrs.items():
                lines.append("%s: %s" % (k, v))
            raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
            if body:
                raw_req += body
            sock.sendall(raw_req)
            raw = _recv_http(sock, timeout, max_body=max_body)
        finally:
            sock.close()
        status, reason, resp_headers, resp_body = parse_http_response(raw)
        if not status and not reason and not resp_headers:
            # Not an HTTP answer (for example the TLS endpoint timed out).
            text = raw[:120].decode("latin-1", "replace") if raw else ""
            return {"error": "not an HTTP response", "preview": text,
                    "ms": round((time.monotonic() - start) * 1000.0, 1)}
        return {
            "status": status,
            "reason": reason,
            "headers": resp_headers,
            "body": resp_body[:max_body].decode("utf-8", "replace"),
            "bytes": len(resp_body),
            "ms": round((time.monotonic() - start) * 1000.0, 1),
        }
    except Exception as exc:  # noqa: BLE001 - a probe reports its error
        return {"error": "%s: %s" % (type(exc).__name__, exc), "ms": round((time.monotonic() - start) * 1000.0, 1)}


def _openssl_x509(der):
    """Decode a DER certificate via the openssl CLI when it is installed."""
    openssl = None
    for cand in ("openssl", "/usr/bin/openssl"):
        try:
            subprocess.run([cand, "version"], capture_output=True, timeout=5, check=True)
            openssl = cand
            break
        except Exception:  # noqa: BLE001
            continue
    if openssl is None:
        return {}
    path = ""
    try:
        fd, path = tempfile.mkstemp(suffix=".der")
        os.write(fd, der)
        os.close(fd)
        out = subprocess.run(
            [openssl, "x509", "-inform", "DER", "-in", path, "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"],
            capture_output=True, timeout=8, text=True,
        ).stdout
    except Exception:  # noqa: BLE001
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
    info = {}
    for line in out.splitlines():
        if line.startswith("subject="):
            info["subject"] = line[len("subject="):].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line[len("issuer="):].strip()
        elif line.startswith("notBefore="):
            info["not_before"] = line[len("notBefore="):].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = line[len("notAfter="):].strip()
        elif "DNS:" in line or "IP Address:" in line:
            info["san"] = line.strip()
    return info


def tls_probe(host, port, timeout=6.0, check_versions=True):
    """TLS handshake details: protocol, cipher, certificate metadata and the
    protocol versions the endpoint accepts."""
    result = {"port": port}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        sock = connect(host, port, timeout=timeout)
        conn = ctx.wrap_socket(sock, server_hostname=host)
        try:
            result["handshake"] = True
            result["protocol"] = conn.version()
            cipher = conn.cipher()
            if cipher:
                result["cipher"] = cipher[0]
            der = conn.getpeercert(binary_form=True) or b""
            if der:
                result["cert_sha256"] = hashlib.sha256(der).hexdigest()
                result.update(_openssl_x509(der))
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        result["handshake"] = False
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
        return result

    if check_versions:
        versions = {}
        probes = []
        for name, attr in (("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3"),
                           ("TLSv1.1", "TLSv1_1"), ("TLSv1.0", "TLSv1")):
            ver = getattr(ssl.TLSVersion, attr, None)
            if ver is not None:
                probes.append((name, ver))
        for name, ver in probes:
            vctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            vctx.check_hostname = False
            vctx.verify_mode = ssl.CERT_NONE
            try:
                vctx.minimum_version = ver
                vctx.maximum_version = ver
                if name in ("TLSv1.1", "TLSv1.0"):
                    try:
                        vctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                    except ssl.SSLError:
                        pass
                vs = connect(host, port, timeout=4.0)
                vs.settimeout(4.0)
                vc = vctx.wrap_socket(vs, server_hostname=host)
                vc.close()
                versions[name] = True
            except Exception:  # noqa: BLE001
                versions[name] = False
        result["versions"] = versions
    return result


# ---------------------------------------------------------------------------
# SMB2
# ---------------------------------------------------------------------------

def _smb2_hdr(cmd, mid, treeid=0, sessionid=0, flags=0, credit=1):
    return (b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 0) +
            struct.pack("<HH", 0, 0) + struct.pack("<H", cmd) + struct.pack("<H", credit) +
            struct.pack("<I", flags) + struct.pack("<I", 0) + struct.pack("<Q", mid) +
            struct.pack("<I", 0) + struct.pack("<I", treeid) + struct.pack("<Q", sessionid) + b"\x00" * 16)


def _smb_send_recv(sock, pkt, timeout=8.0):
    sock.sendall(b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt)
    sock.settimeout(timeout)
    hd = _recv_exact(sock, 4)
    ln = int.from_bytes(hd[1:4], "big")
    data = b""
    while len(data) < ln:
        chunk = sock.recv(ln - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _smb_parse_hdr(resp):
    if len(resp) < 64:
        raise OSError("short SMB2 response (%d bytes)" % len(resp))
    return {
        "status": struct.unpack("<I", resp[8:12])[0],
        "flags": struct.unpack("<I", resp[16:20])[0],
        "cmd": struct.unpack("<H", resp[12:14])[0],
        "treeid": struct.unpack("<I", resp[36:40])[0],
        "sessionid": struct.unpack("<Q", resp[40:48])[0],
        "body": resp[64:],
    }


def _smb_type1():
    flags = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x20000000 | 0x80000000
    return b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", flags) + b"\x00" * 16


def _smb_type3_anon():
    flags = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x20000000 | 0x80000000
    empty = struct.pack("<HHI", 0, 0, 0)
    return (b"NTLMSSP\x00" + struct.pack("<I", 3) + empty * 6 +
            struct.pack("<I", flags) + b"\x00" * 8)


def _smb_session_setup(sock, blob, mid, sessionid=0):
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(blob), 0) + blob
    return _smb_parse_hdr(_smb_send_recv(sock, _smb2_hdr(0x0001, mid, sessionid=sessionid, credit=10) + body))


def _smb_tree_connect(sock, host, share, mid, sessionid):
    path = ("\\\\%s\\%s" % (host, share)).encode("utf-16-le")
    body = struct.pack("<HHHH", 9, 0, 64 + 8, len(path)) + path
    return _smb_parse_hdr(_smb_send_recv(sock, _smb2_hdr(0x0003, mid, sessionid=sessionid, credit=1) + body))


def smb_probe(host, port=445, timeout=8.0):
    """SMB2 negotiate (dialect + SecurityMode signing flags), anonymous NTLM
    session setup and an IPC$ tree connect (null session check)."""
    out = {
        "port": port,
        "negotiate_status": None,
        "dialect": None,
        "dialect_name": None,
        "security_mode": None,
        "signing_enabled": None,
        "signing_required": None,
        "null_session": False,
        "ipc_share": False,
    }
    try:
        sock = connect(host, port, timeout=timeout)
        try:
            dialects = [0x0202, 0x0210, 0x0300]
            cguid = uuid.uuid4().bytes
            body = struct.pack("<HHHHI", 36, len(dialects), 0x03, 0, 0) + cguid + b"\x00" * 8
            body += b"".join(struct.pack("<H", d) for d in dialects)
            resp = _smb_send_recv(sock, _smb2_hdr(0x0000, 0, credit=10) + body, timeout=timeout)
            neg = _smb_parse_hdr(resp)
            out["negotiate_status"] = "0x%x" % neg["status"]
            nb = neg["body"]
            if len(nb) >= 6:
                # MS-SMB2 2.2.4: StructureSize(2), SecurityMode(2), DialectRevision(2), ...
                out["security_mode"] = "0x%x" % struct.unpack("<H", nb[2:4])[0]
                out["signing_enabled"] = bool(struct.unpack("<H", nb[2:4])[0] & 0x01)
                out["signing_required"] = bool(struct.unpack("<H", nb[2:4])[0] & 0x02)
                dial = struct.unpack("<H", nb[4:6])[0]
                out["dialect"] = "0x%x" % dial
                out["dialect_name"] = SMB2_DIALECTS.get(dial, "unknown")
            if neg["status"] != 0:
                return out
            r1 = _smb_session_setup(sock, _smb_type1(), 1)
            sid = r1["sessionid"]
            if r1["status"] == 0xC0000016:  # STATUS_MORE_PROCESSING_REQUIRED
                r2 = _smb_session_setup(sock, _smb_type3_anon(), 2, sessionid=sid)
                sid = r2["sessionid"] or sid
                out["session_status"] = "0x%x" % r2["status"]
                out["null_session"] = r2["status"] == 0
            else:
                out["session_status"] = "0x%x" % r1["status"]
                out["null_session"] = r1["status"] == 0
            if out["null_session"]:
                tc = _smb_tree_connect(sock, host, "IPC$", 3, sid)
                out["ipc_share"] = tc["status"] == 0
                out["ipc_status"] = "0x%x" % tc["status"]
        finally:
            sock.close()
    except Exception as exc:  # noqa: BLE001
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


def smb_shares(host, port=445, shares=None, timeout=8.0):
    """Negotiate SMB2, open an anonymous NTLM session and try a tree connect
    for each candidate share name."""
    names = list(shares) if shares else ["IPC$", "C$", "ADMIN$", "SYSVOL", "NETLOGON", "Users", "Share", "Data"]
    out = {"port": port, "session": False, "shares": {}, "open_shares": []}
    try:
        sock = connect(host, port, timeout=timeout)
        try:
            dialects = [0x0202, 0x0210, 0x0300]
            cguid = uuid.uuid4().bytes
            body = struct.pack("<HHHHI", 36, len(dialects), 0x03, 0, 0) + cguid + b"\x00" * 8
            body += b"".join(struct.pack("<H", d) for d in dialects)
            neg = _smb_parse_hdr(_smb_send_recv(sock, _smb2_hdr(0x0000, 0, credit=10) + body, timeout=timeout))
            if neg["status"] != 0:
                out["error"] = "negotiate status 0x%x" % neg["status"]
                return out
            r1 = _smb_session_setup(sock, _smb_type1(), 1)
            sid = r1["sessionid"]
            if r1["status"] == 0xC0000016:
                r2 = _smb_session_setup(sock, _smb_type3_anon(), 2, sessionid=sid)
                sid = r2["sessionid"] or sid
                out["session"] = r2["status"] == 0
                out["session_status"] = "0x%x" % r2["status"]
            else:
                out["session"] = r1["status"] == 0
                out["session_status"] = "0x%x" % r1["status"]
            if out["session"]:
                for i, name in enumerate(names[:12]):
                    try:
                        tc = _smb_tree_connect(sock, host, name, 10 + i, sid)
                        out["shares"][name] = "0x%x" % tc["status"]
                        if tc["status"] == 0:
                            out["open_shares"].append(name)
                    except Exception as exc:  # noqa: BLE001
                        out["shares"][name] = "error: %s" % type(exc).__name__
        finally:
            sock.close()
    except Exception as exc:  # noqa: BLE001
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


# ---------------------------------------------------------------------------
# SSH / SCP (via the OpenSSH client and sshpass)
# ---------------------------------------------------------------------------

_SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "ConnectTimeout=8",
    "-o", "PreferredAuthentications=password",
    "-o", "PubkeyAuthentication=no",
    "-o", "NumberOfPasswordPrompts=1",
    "-o", "LogLevel=ERROR",
]


def ssh_tools():
    return shutil.which("ssh"), shutil.which("sshpass"), shutil.which("scp")


_USERNAME_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")


def valid_username(name):
    """An SSH account name safe to place before @host: no leading dash (which
    OpenSSH would parse as an option, allowing -oProxyCommand command execution
    on the panel host), no whitespace and no shell metacharacters."""
    return bool(_USERNAME_RE.match(name or ""))


def ssh_exec(host, port, username, password, command, timeout=25.0):
    """Run one command over SSH password authentication."""
    ssh, sshpass, _ = ssh_tools()
    if not ssh:
        return {"ok": False, "error": "ssh client not installed", "tool_missing": True}
    if not valid_username(username):
        return {"ok": False, "error": "invalid username (use letters, digits, . _ -; must not start with -)"}
    if not isinstance(command, str) or not command.strip():
        return {"ok": False, "error": "invalid command (must not be empty)"}
    # A command starting with '-' would be parsed by OpenSSH as an option (for
    # example -oProxyCommand=… runs locally); reject it and also put '--' before
    # the destination so nothing after it can be taken as an option.
    if command.lstrip().startswith("-"):
        return {"ok": False, "error": "invalid command (must not start with -)"}
    # Author: Suhail Akhtar — bug fix: when a password is supplied, password
    # authentication needs sshpass. Without it the old code silently fell back
    # to `ssh -o BatchMode=yes`, which ignores the password and fails with
    # "Permission denied" — reporting valid credentials as an auth failure
    # across every password technique. Surface tool_missing instead (matching
    # scp_copy), and only take the keyless BatchMode path when no password is
    # given.
    if password:
        if not sshpass:
            return {"ok": False, "error": "sshpass not installed", "tool_missing": True}
        args = [sshpass, "-p", password, ssh] + _SSH_OPTS
    else:
        args = [ssh] + ["-o", "BatchMode=yes"] + _SSH_OPTS
    args += ["-p", str(port), "--", "%s@%s" % (username, host), command]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, text=True, errors="replace")
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "ssh timed out after %.0fs" % timeout}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "stdout": (proc.stdout or "")[:4000].strip(),
        "stderr": (proc.stderr or "")[:1000].strip(),
    }


def scp_copy(host, port, username, password, local_path, remote_path, timeout=30.0):
    """Copy a local file to the target over SCP (password authentication)."""
    _, sshpass, scp = ssh_tools()
    if not scp:
        return {"ok": False, "error": "scp client not installed", "tool_missing": True}
    if not sshpass:
        return {"ok": False, "error": "sshpass not installed", "tool_missing": True}
    if not valid_username(username):
        return {"ok": False, "error": "invalid username (use letters, digits, . _ -; must not start with -)"}
    args = [sshpass, "-p", password, scp, "-P", str(port)] + _SSH_OPTS + [
        local_path, "%s@%s:%s" % (username, host, remote_path)]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, text=True, errors="replace")
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "scp timed out after %.0fs" % timeout}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
    return {"ok": proc.returncode == 0, "exit_code": proc.returncode,
            "stdout": (proc.stdout or "")[:1000].strip(), "stderr": (proc.stderr or "")[:1000].strip()}


# ---------------------------------------------------------------------------
# LDAP (BER)
# ---------------------------------------------------------------------------

def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber_tlv(tag, val):
    if isinstance(val, str):
        val = val.encode()
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(n, tag=0x02):
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _ber_tlv(tag, b)


def _ber_octstr(s, tag=0x04):
    return _ber_tlv(tag, s)


def _ber_seq(*parts):
    return _ber_tlv(0x30, b"".join(parts))


def _ber_parse(data, off=0):
    tag = data[off]
    off += 1
    length = data[off]
    off += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[off:off + n], "big")
        off += n
    return tag, data[off:off + length], off + length


def _ldap_msg(mid, op):
    return _ber_seq(_ber_int(mid), op)


def _ldap_bind_req(mid, dn="", pw="", version=3):
    body = _ber_int(version) + _ber_octstr(dn) + _ber_octstr(pw, 0x80)
    return _ldap_msg(mid, _ber_tlv(0x60, body))


def _ldap_search_req(mid, base="", scope=0, filt=None, attrs=None):
    if filt is None:
        filt = b"\x87\x0bobjectClass"
    if attrs is None:
        attrs = []
    attr_bytes = b"".join(_ber_octstr(a) for a in attrs)
    body = (_ber_octstr(base) + _ber_int(scope, 0x0A) + _ber_int(0, 0x0A) +
            _ber_int(0) + _ber_int(0) + _ber_tlv(0x01, b"\x00") + filt + _ber_seq(attr_bytes))
    return _ldap_msg(mid, _ber_tlv(0x63, body))


def _ldap_result_code(op_body):
    # LDAPMessage protocolOp for bindResponse (0x61), searchResDone (0x65):
    # resultCode ENUMERATED, matchedDN, diagnosticMessage.
    if len(op_body) < 3:
        return None, ""
    _, rc_v, off = _ber_parse(op_body, 0)
    rc = int.from_bytes(rc_v, "big")
    diag = ""
    try:
        _, _, off = _ber_parse(op_body, off)  # matchedDN
        _, diag_v, _ = _ber_parse(op_body, off)
        diag = diag_v.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        pass
    return rc, diag


def _ldap_read_messages(sock, timeout=8.0):
    sock.settimeout(timeout)
    data = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        try:
            msgs = _ldap_split(data)
        except Exception:  # noqa: BLE001
            continue
        if any(op and op[0] in (0x65, 0x61, 0x78) for _, op in msgs):
            break
    return data


def _ldap_split(data):
    msgs = []
    off = 0
    while off < len(data):
        tag, val, end = _ber_parse(data, off)
        if tag != 0x30:
            break
        t, mid_v, moff = _ber_parse(val, 0)
        mid = int.from_bytes(mid_v, "big") if t == 0x02 else 0
        msgs.append((mid, val[moff:]))
        off = end
    return msgs


def _ldap_parse_entries(msgs):
    entries = []
    for _, op in msgs:
        if not op:
            continue
        tag = op[0]
        if tag != 0x64:  # searchResEntry
            continue
        _, body, _ = _ber_parse(op, 0)
        _, _dn, off = _ber_parse(body, 0)
        _, attrs_seq, _ = _ber_parse(body, off)
        attrs = {}
        aoff = 0
        while aoff < len(attrs_seq):
            _, pa, aoff = _ber_parse(attrs_seq, aoff)
            _, name_v, poff = _ber_parse(pa, 0)
            name = name_v.decode("utf-8", "replace").lower()
            _, vals_set, _ = _ber_parse(pa, poff)
            vals = []
            voff = 0
            while voff < len(vals_set):
                _, v, voff = _ber_parse(vals_set, voff)
                vals.append(v.decode("utf-8", "replace"))
            attrs[name] = vals
        entries.append(attrs)
    return entries


def _ldap_exchange(host, port, requests, timeout=8.0):
    sock = connect(host, port, timeout=timeout)
    try:
        data = b""
        for req in requests:
            sock.sendall(req)
            data += _ldap_read_messages(sock, timeout=timeout)
        return data
    finally:
        sock.close()


def ldap_rootdse(host, port=389, timeout=8.0):
    """Anonymous bind and a base-scope rootDSE read."""
    out = {"port": port}
    bind_req = _ldap_bind_req(1, "", "")
    search_req = _ldap_search_req(2, "", scope=0, filt=b"\x87\x0bobjectClass",
                                  attrs=["*", "+"])
    raw = _ldap_exchange(host, port, [bind_req, search_req], timeout=timeout)
    msgs = _ldap_split(raw)
    for _, op in msgs:
        if op and op[0] == 0x61:
            _, body, _ = _ber_parse(op, 0)
            rc, diag = _ldap_result_code(body)
            out["anonymous_bind_rc"] = rc
            if diag:
                out["anonymous_bind_diag"] = diag[:200]
        if op and op[0] == 0x65:
            _, body, _ = _ber_parse(op, 0)
            rc, _ = _ldap_result_code(body)
            out["rootdse_rc"] = rc
    entries = _ldap_parse_entries(msgs)
    if entries:
        attrs = entries[0]
        out["rootdse"] = {k: v[:6] for k, v in attrs.items()}
    return out


def ldap_probe(host, port=389, timeout=8.0):
    """Anonymous rootDSE plus an unsigned simple-bind probe with a nonexistent
    DN: resultCode 49 (invalidCredentials) shows the server accepts cleartext
    simple binds (LDAP signing not enforced); 8 (strongerAuthRequired) shows
    signing is enforced."""
    out = {"port": port}
    try:
        out.update(ldap_rootdse(host, port, timeout=timeout))
    except Exception as exc:  # noqa: BLE001
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        return out
    try:
        base = ""
        r = out.get("rootdse") or {}
        if r.get("defaultnamingcontext"):
            base = r["defaultnamingcontext"][0]
        dn = "cn=artex-red-probe-does-not-exist" + (("," + base) if base else "")
        raw = _ldap_exchange(host, port, [_ldap_bind_req(3, dn, "x")], timeout=timeout)
        for _, op in _ldap_split(raw):
            if op and op[0] == 0x61:
                _, body, _ = _ber_parse(op, 0)
                rc, diag = _ldap_result_code(body)
                out["simple_bind_rc"] = rc
                if rc == 8:
                    out["signing_enforced"] = True
                elif rc == 49:
                    out["signing_enforced"] = False
                else:
                    out["signing_enforced"] = None
                if diag:
                    out["simple_bind_diag"] = diag[:200]
    except Exception as exc:  # noqa: BLE001
        out["simple_bind_error"] = "%s: %s" % (type(exc).__name__, exc)
    # Anonymous user search (some DCs allow it).
    try:
        base = ""
        r = out.get("rootdse") or {}
        if r.get("defaultnamingcontext"):
            base = r["defaultnamingcontext"][0]
        if base:
            filt = _ber_tlv(0xA3, _ber_octstr("objectClass=user"))
            req = _ldap_search_req(4, base, scope=2, filt=filt, attrs=["sAMAccountName"])
            raw = _ldap_exchange(host, port, [req], timeout=timeout)
            entries = _ldap_parse_entries(_ldap_split(raw))
            names = []
            for e in entries:
                for n in e.get("samaccountname", []):
                    if n not in names:
                        names.append(n)
            out["anonymous_search"] = {"rc": 0, "count": len(names), "sample": names[:10]}
    except Exception as exc:  # noqa: BLE001
        out["anonymous_search"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
    return out


# ---------------------------------------------------------------------------
# RDP (X.224 connection request with RDP_NEG_REQ)
# ---------------------------------------------------------------------------

def _rdp_negotiate(host, port, requested, timeout=6.0):
    """One X.224 connection request with RDP_NEG_REQ(requested) over TCP."""
    neg = struct.pack("<BBHI", 0x01, 0x00, 8, requested)
    x224 = b"\xe0\x00\x00\x00\x00\x00" + neg
    li = len(x224)
    pkt = struct.pack(">BBH", 0x03, 0x00, 4 + 1 + li) + bytes([li]) + x224
    sock = connect(host, port, timeout=timeout)
    try:
        sock.sendall(pkt)
        sock.settimeout(timeout)
        data = sock.recv(4096)
    finally:
        sock.close()
    # TPKT(4) + X.224 CC header (LI, type, dst-ref, src-ref, class = 7) leaves
    # the RDP_NEG_RSP/FAILURE at offset 11: type(1), flags(1), length(2), value(4).
    if len(data) >= 19 and data[11] == 0x02:
        sel = struct.unpack("<I", data[15:19])[0]
        return {"negotiated": True, "selected_protocol": sel,
                "selected_name": RDP_PROTOCOLS.get(sel, "unknown")}
    if len(data) >= 19 and data[11] == 0x03:
        return {"negotiated": False, "failure_code": struct.unpack("<I", data[15:19])[0]}
    return {"negotiated": False, "raw_hex": data[:32].hex() if data else ""}


def rdp_probe(host, port=3389, timeout=6.0):
    """RDP security negotiation: offers RDP|SSL|NLA and then RDP only, so the
    result distinguishes NLA required (RDP-only refused), NLA optional (HYBRID
    selected when offered but Standard RDP also accepted) and not enforced
    (Standard RDP or plain TLS selected when NLA was offered)."""
    out = {"port": port, "negotiated": False, "selected_protocol": None, "nla": "unknown"}
    try:
        offered = _rdp_negotiate(host, port, 0x0B, timeout=timeout)  # SSL | HYBRID | RDP
        out.update(offered)
        rdp_only = {}
        try:
            rdp_only = _rdp_negotiate(host, port, 0x00, timeout=timeout)  # RDP only
        except Exception as exc:  # noqa: BLE001
            rdp_only = {"error": "%s: %s" % (type(exc).__name__, exc)}
        out["rdp_only"] = rdp_only
        sel = out.get("selected_protocol")
        rdp_only_sel = rdp_only.get("selected_protocol") if rdp_only.get("negotiated") else None
        if sel in (2, 8):
            out["nla"] = "optional" if rdp_only_sel == 0 else "required"
        elif sel in (0, 1):
            out["nla"] = "not_enforced"
    except Exception as exc:  # noqa: BLE001
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


# ---------------------------------------------------------------------------
# Kerberos AS-REQ username probing (TCP 88)
# ---------------------------------------------------------------------------

def _krb_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _krb_tlv(tag, val):
    if isinstance(val, str):
        val = val.encode()
    return bytes([tag]) + _krb_len(len(val)) + val


def _krb_int(n, tag=0x02):
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _krb_tlv(tag, b)


def _krb_seq(*parts):
    return _krb_tlv(0x30, b"".join(parts))


def _krb_ctx(n, inner):
    return _krb_tlv(0xA0 | n, inner)


def _krb_principal(name, ntype=1):
    return _krb_seq(_krb_ctx(0, _krb_int(ntype)), _krb_ctx(1, _krb_seq(_krb_tlv(0x1B, name))))


def _krb_build_as_req(user, realm):
    nonce = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
    till = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + 3600))
    kdc_opts = _krb_tlv(0x03, b"\x00\x40\x81\x00\x10")
    sname = _krb_seq(_krb_ctx(0, _krb_int(2)), _krb_ctx(1, _krb_seq(_krb_tlv(0x1B, "krbtgt"), _krb_tlv(0x1B, realm))))
    req_body = _krb_seq(
        _krb_ctx(0, kdc_opts),
        _krb_ctx(1, _krb_principal(user, 1)),
        _krb_ctx(2, _krb_tlv(0x1B, realm)),
        _krb_ctx(3, sname),
        _krb_ctx(5, _krb_tlv(0x18, till)),
        _krb_ctx(7, _krb_int(nonce)),
        _krb_ctx(8, _krb_seq(_krb_int(18), _krb_int(17), _krb_int(23))),
    )
    kdc_req = _krb_seq(_krb_ctx(1, _krb_int(5)), _krb_ctx(2, _krb_int(10)), _krb_ctx(4, req_body))
    return _krb_tlv(0x6A, kdc_req)  # application tag 10 (AS-REQ)


def _krb_children(data):
    off = 0
    out = []
    while off < len(data):
        tag, val, off = _ber_parse(data, off)
        out.append((tag, val))
    return out


def kerberos_user(host, realm, user, port=88, timeout=6.0):
    """Send an AS-REQ for one username and interpret the KDC answer."""
    realm = realm.upper()
    req = _krb_build_as_req(user, realm)
    try:
        sock = connect(host, port, timeout=timeout)
        try:
            sock.settimeout(timeout)
            sock.sendall(struct.pack(">I", len(req)) + req)
            hdr = _recv_exact(sock, 4)
            ln = struct.unpack(">I", hdr)[0]
            data = _recv_exact(sock, ln)
        finally:
            sock.close()
    except Exception as exc:  # noqa: BLE001
        return {"user": user, "result": "error", "error": "%s: %s" % (type(exc).__name__, exc)}
    tag, body, _ = _ber_parse(data, 0)
    if tag == 0x6B:  # AS-REP: account exists and needs no pre-authentication
        return {"user": user, "result": "exists_no_preauth", "account_valid": True}
    if tag == 0x7E:  # KRB-ERROR
        _, inner, _ = _ber_parse(body, 0)
        code = None
        for t, v in _krb_children(inner):
            if t == 0xA6:
                _, c, _ = _ber_parse(v, 0)
                code = int.from_bytes(c, "big")
        names = {6: "not_found", 25: "exists_preauth", 18: "disabled",
                 24: "preauth_failed", 60: "wrong_realm", 12: "not_found"}
        result = names.get(code, "error")
        return {"user": user, "result": result, "code": code,
                "account_valid": result in ("exists_preauth", "disabled", "preauth_failed")}
    return {"user": user, "result": "unknown", "tag": "0x%x" % tag}


def kerberos_enumerate(host, realm, usernames, port=88, timeout=6.0):
    results = [kerberos_user(host, realm, u, port=port, timeout=timeout) for u in usernames]
    valid = [r["user"] for r in results if r.get("account_valid")]
    return {
        "realm": realm.upper(),
        "tested": len(results),
        "valid": valid,
        "valid_count": len(valid),
        "results": results,
    }


# ---------------------------------------------------------------------------
# SNMP v2c default-community check (UDP)
# ---------------------------------------------------------------------------

def _snmp_oid(oid):
    arcs = [int(a) for a in oid.strip(".").split(".")]
    out = bytes([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out += b"\x00"
            continue
        chunk = []
        while arc:
            chunk.insert(0, arc & 0x7F)
            arc >>= 7
        for i in range(len(chunk) - 1):
            chunk[i] |= 0x80
        out += bytes(chunk)
    return _ber_tlv(0x06, out)


def snmp_get(host, community="public", oids=("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"),
             timeout=2.0, port=161):
    """SNMP v2c GetRequest over UDP. Returns {oid: value} or raises."""
    req_id = int.from_bytes(os.urandom(2), "big") | 1
    varbinds = b"".join(_ber_seq(_snmp_oid(o), b"\x05\x00") for o in oids)
    pdu = _ber_tlv(0xA0, _ber_int(req_id) + _ber_int(0) + _ber_int(0) + _ber_seq(varbinds))
    msg = _ber_seq(_ber_int(1), _ber_octstr(community), pdu)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(msg, (host, port))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    tag, body, _ = _ber_parse(data, 0)
    if tag != 0x30:
        raise OSError("not an SNMP message")
    off = 0
    _, _, off = _ber_parse(body, off)       # version
    _, _, off = _ber_parse(body, off)       # community
    _, pdu_body, _ = _ber_parse(body, off)
    o = 0
    _, _, o = _ber_parse(pdu_body, o)       # request-id
    _, _, o = _ber_parse(pdu_body, o)       # error-status
    _, _, o = _ber_parse(pdu_body, o)       # error-index
    _, vbl, _ = _ber_parse(pdu_body, o)
    values = {}
    voff = 0
    while voff < len(vbl):
        _, vb, voff = _ber_parse(vbl, voff)
        _, oid_raw, poff = _ber_parse(vb, 0)
        _, val_raw, _ = _ber_parse(vb, poff)
        arcs = []
        if oid_raw:
            first = oid_raw[0]
            arcs = [first // 40, first % 40]
            cur = 0
            for b in oid_raw[1:]:
                cur = (cur << 7) | (b & 0x7F)
                if not b & 0x80:
                    arcs.append(cur)
                    cur = 0
        values[".".join(str(a) for a in arcs)] = val_raw.decode("utf-8", "replace").strip("\x00")
    return values


# ---------------------------------------------------------------------------
# HTTP forward-proxy probe
# ---------------------------------------------------------------------------

def http_forward_proxy_probe(host, port, probe_url, timeout=6.0, tls=False):
    """Ask host:port to fetch an absolute URL (HTTP forward-proxy behaviour)."""
    res = http_request(host, port, method="GET", absolute_url=probe_url, timeout=timeout, tls=tls,
                       host_header=probe_url.split("://", 1)[-1].split("/", 1)[0])
    status = res.get("status", 0)
    body = (res.get("body") or "")[:200]
    ok = bool(status) and (status in (200, 201, 204, 301, 302, 304) or "html" in body.lower())
    return {"is_proxy": ok, "status": status, "ms": res.get("ms"),
            "body_preview": body, "error": res.get("error", "")}


if __name__ == "__main__":
    # Tiny self-check: parse a port list and print the module version.
    print("artex netprobe 1.0", "ports:", len(parse_ports("22,80,443,8000-8002")),
          "proxy:", proxy_from_env())
