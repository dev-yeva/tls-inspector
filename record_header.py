import socket
import struct
from dataclasses import dataclass
from enum import IntEnum

from shared import ProtocolVersion

MAX_FRAGMENT = 2**14 + 2048  # RFC 5246: 2^14 + 2048 for encrypted records


class ContentType(IntEnum):
    CHANGE_CIPHER_SPEC = 0x14
    ALERT = 0x15
    HANDSHAKE = 0x16
    APPLICATION_DATA = 0x17


@dataclass(slots=True)
class RecordHeader:
    protocol_version: ProtocolVersion
    fragment: bytes
    content_type: int = ContentType.HANDSHAKE

    def to_bytes(self) -> bytes:
        return (
            struct.pack(
                "!B2sH",
                self.content_type,
                self.protocol_version.to_bytes(),
                len(self.fragment),
            )
            + self.fragment
        )

    @classmethod
    def read(cls, sock: socket.socket) -> "RecordHeader":
        header = recv_exact(sock, 5)
        content_type, version, length = struct.unpack("!B2sH", header)
        if length > MAX_FRAGMENT:
            raise ValueError(f"record too large: {length}")
        return cls(ProtocolVersion.from_bytes(version), recv_exact(sock, length), content_type)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed by server")
        buf += chunk
    return bytes(buf)
