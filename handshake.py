import struct
from dataclasses import dataclass, field
from enum import IntEnum

from extensions import build_extensions, parse_extensions
from shared import CipherSuites, ProtocolVersion, Random
from shared.protocol_version import TLS_1_2


class HandshakeType(IntEnum):
    CLIENT_HELLO = 0x01
    SERVER_HELLO = 0x02
    CERTIFICATE = 0x0B
    SERVER_KEY_EXCHANGE = 0x0C
    CERTIFICATE_REQUEST = 0x0D
    SERVER_HELLO_DONE = 0x0E
    CLIENT_KEY_EXCHANGE = 0x10


@dataclass(slots=True)
class Handshake:
    message_type: int
    body: bytes

    def to_bytes(self) -> bytes:
        return struct.pack("!B", self.message_type) + len(self.body).to_bytes(3, "big") + self.body


def parse_handshake_messages(buffer: bytes) -> tuple[list[Handshake], bytes]:
    """Extracts all complete handshake messages from a byte stream.

    Returns (messages, remainder); the remainder is the beginning of an incomplete message
    that will be continued in the next record (a message may be split across
    multiple TLS records, and a single record may contain multiple messages).
    """
    messages = []
    pos = 0
    while len(buffer) - pos >= 4:
        msg_type = buffer[pos]
        length = int.from_bytes(buffer[pos + 1 : pos + 4], "big")
        if len(buffer) - pos - 4 < length:
            break
        messages.append(Handshake(msg_type, buffer[pos + 4 : pos + 4 + length]))
        pos += 4 + length
    return messages, buffer[pos:]


@dataclass(slots=True)
class ClientHello:
    protocol_version: ProtocolVersion = TLS_1_2
    random: Random = field(default_factory=Random)
    session_id: bytes = b""  # empty means a new session
    cipher_suites: CipherSuites = field(default_factory=CipherSuites)
    host: str | None = None  # used for SNI

    # One compression method: null. TLS compression is disabled due to CRIME (CVE-2012-4929).
    compression_method = b"\x01\x00"

    def to_bytes(self) -> bytes:
        return Handshake(HandshakeType.CLIENT_HELLO, self.body()).to_bytes()

    def body(self) -> bytes:
        return (
            self.protocol_version.to_bytes()
            + self.random.to_bytes()
            + bytes([len(self.session_id)])
            + self.session_id
            + self.cipher_suites.to_bytes()
            + self.compression_method
            + build_extensions(self.host)
        )


@dataclass(slots=True)
class ServerHello:
    protocol_version: ProtocolVersion
    random: Random
    session_id: bytes
    cipher_suite: int
    compression_method: int
    extensions: list[tuple[int, bytes]]

    @classmethod
    def parse(cls, body: bytes) -> "ServerHello":
        try:
            version = ProtocolVersion.from_bytes(body[0:2])
            random = Random.from_bytes(body[2:34])
            sid_len = body[34]
            pos = 35
            session_id = body[pos : pos + sid_len]
            pos += sid_len
            (cipher_suite,) = struct.unpack_from("!H", body, pos)
            compression = body[pos + 2]
            pos += 3
            extensions: list[tuple[int, bytes]] = []
            if pos < len(body):
                (ext_len,) = struct.unpack_from("!H", body, pos)
                pos += 2
                extensions = parse_extensions(body[pos : pos + ext_len])
        except (IndexError, struct.error, ValueError) as e:
            raise ValueError(f"malformed ServerHello: {e}") from e
        return cls(version, random, bytes(session_id), cipher_suite, compression, extensions)


def parse_certificate_message(body: bytes) -> list[bytes]:
    """TLS 1.2 Certificate: a list of DER-encoded certificates (the first is the leaf)."""
    try:
        total = int.from_bytes(body[0:3], "big")
        if total != len(body) - 3:
            raise ValueError("certificate list length mismatch")
        certs = []
        pos = 3
        while pos < len(body):
            length = int.from_bytes(body[pos : pos + 3], "big")
            pos += 3
            if pos + length > len(body):
                raise ValueError("truncated certificate")
            certs.append(bytes(body[pos : pos + length]))
            pos += length
    except ValueError as e:
        raise ValueError(f"malformed Certificate: {e}") from e
    return certs
