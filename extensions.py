"""Построение TLS extensions для ClientHello и разбор расширений ServerHello."""

import struct

SERVER_NAME = 0x0000
SUPPORTED_GROUPS = 0x000A
EC_POINT_FORMATS = 0x000B
SIGNATURE_ALGORITHMS = 0x000D
RENEGOTIATION_INFO = 0xFF01
EXTENDED_MASTER_SECRET = 0x0017
SESSION_TICKET = 0x0023

EXTENSION_NAMES = {
    SERVER_NAME: "server_name",
    SUPPORTED_GROUPS: "supported_groups",
    EC_POINT_FORMATS: "ec_point_formats",
    SIGNATURE_ALGORITHMS: "signature_algorithms",
    EXTENDED_MASTER_SECRET: "extended_master_secret",
    SESSION_TICKET: "session_ticket",
    RENEGOTIATION_INFO: "renegotiation_info",
    0x0010: "application_layer_protocol_negotiation",
    0x0005: "status_request",
}


def ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def server_name(host: str) -> bytes:
    name = host.encode("idna")
    entry = b"\x00" + struct.pack("!H", len(name)) + name  # name_type=host_name
    return ext(SERVER_NAME, struct.pack("!H", len(entry)) + entry)


def supported_groups(groups: tuple[int, ...] = (0x001D, 0x0017, 0x0018)) -> bytes:
    body = struct.pack(f"!{len(groups)}H", *groups)  # x25519, secp256r1, secp384r1
    return ext(SUPPORTED_GROUPS, struct.pack("!H", len(body)) + body)


def ec_point_formats() -> bytes:
    return ext(EC_POINT_FORMATS, b"\x01\x00")  # uncompressed


def signature_algorithms(
    algs: tuple[int, ...] = (0x0401, 0x0403, 0x0804, 0x0501, 0x0601),
) -> bytes:
    body = struct.pack(f"!{len(algs)}H", *algs)
    return ext(SIGNATURE_ALGORITHMS, struct.pack("!H", len(body)) + body)


def build_extensions(host: str | None) -> bytes:
    """Возвращает блок расширений вместе с 2-байтовым префиксом длины."""
    parts = []
    if host:
        parts.append(server_name(host))
    parts += [supported_groups(), ec_point_formats(), signature_algorithms()]
    block = b"".join(parts)
    return struct.pack("!H", len(block)) + block


def parse_extensions(data: bytes) -> list[tuple[int, bytes]]:
    """Разбирает блок расширений (без префикса длины) в список (type, data)."""
    result = []
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError("truncated extension header")
        ext_type, length = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + length > len(data):
            raise ValueError("truncated extension body")
        result.append((ext_type, data[pos : pos + length]))
        pos += length
    return result


def extension_name(ext_type: int) -> str:
    return EXTENSION_NAMES.get(ext_type, f"0x{ext_type:04x}")
