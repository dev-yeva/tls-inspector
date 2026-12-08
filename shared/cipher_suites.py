import struct
from dataclasses import dataclass, field

# Suite ID -> IANA name. Includes suites we offer and commonly used suites.
CIPHER_SUITE_NAMES: dict[int, str] = {
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}

DEFAULT_CIPHER_SUITES: tuple[int, ...] = (
    0xC02F,  # ECDHE-RSA-AES128-GCM
    0xC02B,  # ECDHE-ECDSA-AES128-GCM
    0x009C,  # RSA-AES128-GCM
    0xC030,  # ECDHE-RSA-AES256-GCM
    0xC02C,  # ECDHE-ECDSA-AES256-GCM
    0x009D,  # RSA-AES256-GCM
    0xCCA8,  # ECDHE-RSA-CHACHA20-POLY1305
    0xCCA9,  # ECDHE-ECDSA-CHACHA20-POLY1305
    0xC027,  # ECDHE-RSA-AES128-CBC-SHA256
    0xC013,  # ECDHE-RSA-AES128-CBC-SHA
    0xC014,  # ECDHE-RSA-AES256-CBC-SHA
    0x002F,  # RSA-AES128-CBC-SHA
    0x0035,  # RSA-AES256-CBC-SHA
)


def cipher_suite_name(suite: int) -> str:
    return CIPHER_SUITE_NAMES.get(suite, f"unknown (0x{suite:04X})")


@dataclass(slots=True)
class CipherSuites:
    suites: tuple[int, ...] = field(default=DEFAULT_CIPHER_SUITES)

    def to_bytes(self) -> bytes:
        body = struct.pack(f"!{len(self.suites)}H", *self.suites)
        return struct.pack("!H", len(body)) + body
