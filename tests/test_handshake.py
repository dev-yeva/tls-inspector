import pytest

from handshake import (
    ClientHello,
    Handshake,
    HandshakeType,
    ServerHello,
    parse_certificate_message,
    parse_handshake_messages,
)
from record_header import ContentType, RecordHeader
from shared import ProtocolVersion
from shared.protocol_version import TLS_1_0


def test_handshake_framing():
    assert Handshake(HandshakeType.SERVER_HELLO_DONE, b"").to_bytes() == b"\x0e\x00\x00\x00"
    assert Handshake(1, b"abc").to_bytes() == b"\x01\x00\x00\x03abc"


def test_record_header_to_bytes():
    rec = RecordHeader(TLS_1_0, b"xyz")
    assert rec.to_bytes() == b"\x16\x03\x01\x00\x03xyz"
    assert RecordHeader(TLS_1_0, b"", ContentType.ALERT).to_bytes()[0] == 0x15


def test_client_hello_structure():
    hello = ClientHello(host="example.com")
    raw = hello.to_bytes()
    assert raw[0] == HandshakeType.CLIENT_HELLO
    assert int.from_bytes(raw[1:4], "big") == len(raw) - 4
    body = raw[4:]
    assert body[:2] == b"\x03\x03"
    assert body[34] == 0  # пустой session_id
    suites_len = int.from_bytes(body[35:37], "big")
    assert suites_len == 2 * len(hello.cipher_suites.suites)
    pos = 37 + suites_len
    assert body[pos : pos + 2] == b"\x01\x00"  # compression: null only
    ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
    assert pos + 4 + ext_len == len(body)
    assert b"example.com" in body


def test_client_hellos_have_different_randoms():
    assert ClientHello().random.to_bytes() != ClientHello().random.to_bytes()


def make_server_hello_body(version=b"\x03\x03", sid=b"", suite=0xC02F, exts=b""):
    body = version + bytes(32) + bytes([len(sid)]) + sid + suite.to_bytes(2, "big") + b"\x00"
    if exts is not None:
        body += len(exts).to_bytes(2, "big") + exts
    return body


def test_parse_server_hello():
    exts = b"\xff\x01\x00\x01\x00"
    sh = ServerHello.parse(make_server_hello_body(sid=b"\xaa" * 32, exts=exts))
    assert sh.protocol_version == ProtocolVersion(3, 3)
    assert sh.session_id == b"\xaa" * 32
    assert sh.cipher_suite == 0xC02F
    assert sh.compression_method == 0
    assert sh.extensions == [(0xFF01, b"\x00")]


def test_parse_server_hello_without_extensions():
    body = make_server_hello_body(exts=None)
    assert ServerHello.parse(body).extensions == []


def test_parse_server_hello_malformed():
    with pytest.raises(ValueError):
        ServerHello.parse(b"\x03\x03" + bytes(10))


def test_parse_handshake_messages_multiple_and_partial():
    m1 = Handshake(HandshakeType.SERVER_HELLO, b"AAAA").to_bytes()
    m2 = Handshake(HandshakeType.CERTIFICATE, b"B" * 10).to_bytes()
    msgs, rest = parse_handshake_messages(m1 + m2[:7])
    assert [m.message_type for m in msgs] == [HandshakeType.SERVER_HELLO]
    assert rest == m2[:7]
    msgs, rest = parse_handshake_messages(rest + m2[7:])
    assert msgs[0].body == b"B" * 10
    assert rest == b""


def test_parse_handshake_messages_short_header():
    assert parse_handshake_messages(b"\x02\x00") == ([], b"\x02\x00")


def test_parse_certificate_message():
    certs = [b"cert-one", b"cert-two!"]
    lst = b"".join(len(c).to_bytes(3, "big") + c for c in certs)
    assert parse_certificate_message(len(lst).to_bytes(3, "big") + lst) == certs
    assert parse_certificate_message(b"\x00\x00\x00") == []


def test_parse_certificate_message_malformed():
    with pytest.raises(ValueError):
        parse_certificate_message(b"\x00\x00\x09\x00\x00\x05ab")
    with pytest.raises(ValueError):
        parse_certificate_message(b"\x00\x00\x06\x00\x00\x09abc")
