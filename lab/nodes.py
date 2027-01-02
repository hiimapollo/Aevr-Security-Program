"""Two local status replicas. A fresh process requires a new approved epoch."""
import hashlib
import struct
import threading
import time

FRAME = struct.Struct("!BBIQ")


class Replica:
    def __init__(self, peer, epoch, expires):
        now = time.monotonic()
        if (type(peer) is not bytes or len(peer) != 32
                or type(epoch) is not int or not 1 <= epoch < 2**32
                or type(expires) is not float or not now < expires <= now+60):
            raise ValueError("invalid pairing")
        self.lock = threading.Lock()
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
        end = min(time.monotonic() + 1,self.expires)
        raw = bytearray()
        while len(raw) < FRAME.size:
            left = end-time.monotonic()
            if not left > 0:
                return b"D"
            stream.settimeout(left)
            block = stream.recv(FRAME.size-len(raw))
            if not block:
                return b"D"
            raw.extend(block)
        version, op, epoch, seq = FRAME.unpack(raw)
        # No socket reads inside the admission lock.
        with self.lock:
            if (version != 1 or op != 1 or epoch != self.epoch or seq <= self.last
                    or not time.monotonic() < end):
                return b"D"
            if not self.remaining:
                return b"L"
            self.last = seq
            self.remaining -= 1
            return b"Y"
