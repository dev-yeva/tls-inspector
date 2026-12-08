import struct
from dataclasses import dataclass

_NAMES = {
    (3, 0): "SSL 3.0",
    (3, 1): "TLS 1.0",
    (3, 2): "TLS 1.1",
    (3, 3): "TLS 1.2",
    (3, 4): "TLS 1.3",
}


@dataclass(frozen=True, slots=True)
class ProtocolVersion:
    major: int
    minor: int

    def to_bytes(self) -> bytes:
        return struct.pack("!BB", self.major, self.minor)

    @classmethod
    def from_bytes(cls, data: bytes) -> "ProtocolVersion":
        if len(data) != 2:
            raise ValueError("protocol version must be exactly 2 bytes")
        return cls(data[0], data[1])

    @property
    def name(self) -> str:
        return _NAMES.get((self.major, self.minor), f"unknown (0x{self.major:02x}{self.minor:02x})")

    def __str__(self) -> str:
        return self.name


TLS_1_0 = ProtocolVersion(3, 1)
TLS_1_2 = ProtocolVersion(3, 3)
