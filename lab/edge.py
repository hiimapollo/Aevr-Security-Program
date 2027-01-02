"""Offline TLS 1.3 lab adapter. No listener, resolver or configurable destination."""
import hashlib
import os
from pathlib import Path
import socket
import ssl
import struct
import time


def pin(der):
    return hashlib.sha256(der).digest()


def context(server, identity, trust, *, key_fd=None):
    client_lab = not server and os.getuid() == 1003 and Path.cwd() == Path("/client")
    if (not (client_lab or (os.getuid() == 1000 and Path.cwd() == Path("/tmp/work")))
            or identity not in (("old","new","expired") if server else ("first","second","other","past"))
            or not 1 <= len(trust) <= 8192):
        raise PermissionError
    role = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(role)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    if key_fd is None:
        ctx.load_cert_chain(identity + ".pem", identity + ".key")
    else:
        m = os.fstat(key_fd)
        if not server or m.st_uid != os.getuid() or m.st_nlink or m.st_mode & 0o777 != 0o400:
            raise PermissionError
        ctx.load_cert_chain("/"+identity+".crt", f"/proc/self/fd/{key_fd}")
    ctx.load_verify_locations(cadata=trust)
    if server:
        ctx.num_tickets = 0
    else:
        ctx.hostname_checks_common_name = False
    return ctx


def exchange(stream, expected, revoked, operation=b"A", hostname="gateway.test"):
    """One fixed operation per authenticated connection."""
    if pin(stream.getpeercert(True)) != expected or expected in revoked:
        raise PermissionError("server identity refused")
    if stream.server_hostname != hostname or hostname != "gateway.test":
        raise PermissionError("wrong service")
    stream.sendall(operation)
    answer = bytearray()
    end = time.monotonic() + 1
    while len(answer) < 3:
        stream.settimeout(max(0, end-time.monotonic()))
        block = stream.recv(3-len(answer))
        if not block:
            raise EOFError
        answer.extend(block)
    return status_code(bytes(answer))


_REASONS = {b"200":b"OK", b"429":b"Too Many Requests", b"503":b"Service Unavailable",
            b"502":b"Bad Gateway", b"504":b"Gateway Timeout"}


def status_code(code):
    if code not in _REASONS:
        raise ValueError("invalid lab status")
    return int(code)


def receipt(data):
    """Exact output vocabulary of the one-order guest, never general HTTP."""
    code = data[9:12]
    status_code(code)
    prefix = (b"HTTP/1.1 " + code + b" " + _REASONS[code] +
              b"\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
              b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-ID: ")
    token = data[len(prefix):len(prefix)+32]
    if len(token)!=32 or any(c not in b"0123456789abcdef" for c in token):
        raise ValueError("invalid lab receipt")
    retry = b"Retry-After: 1\r\n" if code in (b"429",b"503") else b""
    suffix = b"2\r\n\r\nok" if code==b"200" else b"0\r\n\r\n"
    if data != prefix + token + b"\r\n" + retry + b"Content-Length: " + suffix:
        raise ValueError("invalid lab reply")
    return code


def admitted(stream, clients, revoked, *, gateway_pid=None, authority=None):
    """The private fixture maps an approved leaf to a subject, never a supplied header."""
    if os.getuid() != 1000 or Path.cwd() != Path("/tmp/work"):
        raise PermissionError
    identity = pin(stream.getpeercert(True))
    subject = clients.get(identity)
    if identity in revoked or type(subject) is not int or not 1 <= subject <= 16:
        raise PermissionError("client identity refused")
    if stream.recv(1) != b"A":
        raise ValueError("unknown operation")
    body = b'{"item":1,"units":1,"priority":false}'
    msg = (f"POST /api HTTP/1.1\r\nHost: gateway.test\r\nX-Lab-Subject: {subject}\r\n"
           f"X-Forwarded-For: 192.0.2.9\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
    with socket.socket(socket.AF_UNIX) as front:
        front.settimeout(1)
        if gateway_pid is None:
            front.connect("gateway.sock")
        else:
            if authority is None or identity in revocations(*authority):
                raise PermissionError
            front.connect("/bridge/gateway.sock")
            peer = struct.unpack("3i", front.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if gateway_pid <= 1 or peer != (gateway_pid, 1001, 1004):
                raise PermissionError("wrong gateway")
            # The TLS read and local connect can span a revocation or expiry.
            if identity in revocations(*authority):
                raise PermissionError
        front.sendall(msg)
        front.shutdown(socket.SHUT_WR)
        data = bytearray()
        end = time.monotonic()+1
        while len(data) < 1024:
            front.settimeout(max(0, end-time.monotonic()))
            part = front.recv(1024-len(data))
            if not part:
                break
            data.extend(part)
        stream.sendall(receipt(bytes(data)))

def snapshot(epoch, first, expires):
    """Canonical bytes. The checksum is for damage detection, never authority."""
    if (type(epoch) is not int or epoch not in (1,2)
            or type(first) is not bytes or len(first) != 32
            or type(expires) is not int or not 0 < expires < 2**64):
        raise PermissionError
    denied = first.hex() if epoch == 2 else "-"
    body = f"v2 {epoch} {expires} {denied}\n".encode()
    return body + hashlib.sha256(body).hexdigest().encode() + b"\n"


def revocations(epoch, first, expires):
    """Reconstruct the entire grant from independent supervisor inputs."""
    import stat
    expected = snapshot(epoch, first, expires)
    path = "/revocations"
    def identity(m):
        return (m.st_dev,m.st_ino,m.st_uid,m.st_mode,m.st_size,m.st_nlink,m.st_ctime_ns)
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        m = os.fstat(fd)
        if (not stat.S_ISREG(m.st_mode) or m.st_uid or m.st_nlink != 1
                or stat.S_IMODE(m.st_mode) != 0o444 or m.st_size != len(expected)):
            raise PermissionError
        with open(f"/proc/self/fd/{fd}", "rb") as f:
            if (f.read(len(expected)+1) != expected
                    or identity(os.fstat(f.fileno())) != identity(m)
                    or identity(os.lstat(path)) != identity(m)):
                raise PermissionError
    finally:
        os.close(fd)
    if time.monotonic_ns() >= expires:
        raise PermissionError
    return {first} if epoch == 2 else set()
