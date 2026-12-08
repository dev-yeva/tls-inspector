import os
import time
from dataclasses import dataclass, field


def _now() -> bytes:
    return int(time.time()).to_bytes(4, "big")


@dataclass(slots=True)
class Random:
    """32 bytes: 4 bytes of gmt_unix_time + 28 random bytes (RFC 5246, 7.4.1.2)."""

    gmt_unix_time: bytes = field(default_factory=_now)
    random: bytes = field(default_factory=lambda: os.urandom(28))

    def __post_init__(self) -> None:
        if len(self.gmt_unix_time) != 4 or len(self.random) != 28:
            raise ValueError("Random must be 4 + 28 bytes")

    def to_bytes(self) -> bytes:
        return self.gmt_unix_time + self.random

    @classmethod
    def from_bytes(cls, data: bytes) -> "Random":
        if len(data) != 32:
            raise ValueError("Random must be exactly 32 bytes")
        return cls(data[:4], data[4:])
