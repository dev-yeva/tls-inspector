import ipaddress
import socket
from dataclasses import dataclass, field

from extensions import extension_name
from handshake import (
    ClientHello,
    HandshakeType,
    ServerHello,
    parse_certificate_message,
    parse_handshake_messages,
)
from record_header import ContentType, RecordHeader
from shared import cipher_suite_name
from shared.protocol_version import TLS_1_0

ALERT_LEVELS = {1: "warning", 2: "fatal"}
ALERT_DESCRIPTIONS = {
    0: "close_notify",
    10: "unexpected_message",
    40: "handshake_failure",
    42: "bad_certificate",
    46: "certificate_unknown",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    112: "unrecognized_name",
}

MAX_HANDSHAKE_RECORDS = 64  # protects against an endless stream from the server


class TLSAlert(Exception):
    def __init__(self, level: int, description: int):
        self.level = level
        self.description = description
        super().__init__(
            f"server sent alert: {ALERT_LEVELS.get(level, level)}, "
            f"{ALERT_DESCRIPTIONS.get(description, description)}"
        )


class ProtocolError(Exception):
    pass


@dataclass(slots=True)
class InspectionResult:
    host: str
    port: int
    server_hello: ServerHello
    certificates: list[bytes] = field(default_factory=list)
    server_name: str | None = None  # domain used for SNI and certificate validation

    @property
    def check_name(self) -> str:
        return self.server_name or self.host

    @property
    def version(self):
        return self.server_hello.protocol_version

    @property
    def cipher_suite_id(self) -> int:
        return self.server_hello.cipher_suite

    @property
    def cipher_suite(self) -> str:
        return cipher_suite_name(self.server_hello.cipher_suite)

    @property
    def extension_names(self) -> list[str]:
        return [extension_name(t) for t, _ in self.server_hello.extensions]


def read_handshake(sock: socket.socket) -> tuple[ServerHello, list[bytes]]:
    server_hello: ServerHello | None = None
    certificates: list[bytes] = []
    buffer = b""
    for _ in range(MAX_HANDSHAKE_RECORDS):
        record = RecordHeader.read(sock)
        if record.content_type == ContentType.ALERT:
            if len(record.fragment) < 2:
                raise ProtocolError("truncated alert")
            raise TLSAlert(record.fragment[0], record.fragment[1])
        if record.content_type != ContentType.HANDSHAKE:
            raise ProtocolError(f"unexpected record type 0x{record.content_type:02x}")
        messages, buffer = parse_handshake_messages(buffer + record.fragment)
        for msg in messages:
            if msg.message_type == HandshakeType.SERVER_HELLO:
                server_hello = ServerHello.parse(msg.body)
            elif msg.message_type == HandshakeType.CERTIFICATE:
                certificates = parse_certificate_message(msg.body)
            elif msg.message_type == HandshakeType.SERVER_HELLO_DONE:
                if server_hello is None:
                    raise ProtocolError("ServerHelloDone before ServerHello")
                return server_hello, certificates
    raise ProtocolError("server did not finish its handshake flight")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def inspect(
    host: str, port: int = 443, timeout: float = 5.0, server_name: str | None = None
) -> InspectionResult:
    """Connects to host:port. server_name is the domain used for SNI and certificate
    validation (defaults to host). RFC 6066 prohibits SNI with IP addresses, so SNI is
    omitted for IPs."""

    name = server_name or host
    hello = ClientHello(host=None if is_ip(name) else name)

    # The record-layer version is TLS 1.0 for maximum compatibility (RFC 5246, E.1).
    record = RecordHeader(TLS_1_0, hello.to_bytes())

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(record.to_bytes())
        server_hello, certs = read_handshake(sock)

    return InspectionResult(host, port, server_hello, certs, server_name)
