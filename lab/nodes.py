"""Two local status replicas. A fresh process requires a new approved epoch."""
import hashlib
import struct
import time

FRAME = struct.Struct("!BBIQ")


class Replica:
    def __init__(self, peer, epoch, expires):
        self.peer = peer
        self.epoch = epoch
        self.expires = expires
        self.last = 0
        self.remaining = 2

    def status(self, stream):
        # One authenticated read per connection. No payload or mutation operation.
        if (stream.version() != "TLSv1.3" or stream.session_reused or
                hashlib.sha256(stream.getpeercert(True)).digest() != self.peer):
            return b"D"
        end = time.monotonic() + 1
        raw = bytearray()
        while len(raw) < FRAME.size:
            stream.settimeout(max(0, end-time.monotonic()))
            block = stream.recv(FRAME.size-len(raw))
            if not block:
                return b"D"
            raw.extend(block)
        version, op, epoch, seq = FRAME.unpack(raw)
        if (version != 1 or op != 1 or epoch != self.epoch or seq <= self.last
                or time.monotonic() >= self.expires):
            return b"D"
        if not self.remaining:
            return b"L"
        self.last = seq
        self.remaining -= 1
        return b"Y"
