import pytest

from shared import CipherSuites, ProtocolVersion, Random, cipher_suite_name
from shared.cipher_suites import DEFAULT_CIPHER_SUITES


def test_protocol_version_roundtrip_and_names():
    v = ProtocolVersion(3, 3)
    assert v.to_bytes() == b"\x03\x03"
    assert ProtocolVersion.from_bytes(b"\x03\x03") == v
    assert str(v) == "TLS 1.2"
    assert str(ProtocolVersion(3, 1)) == "TLS 1.0"
    assert str(ProtocolVersion(3, 4)) == "TLS 1.3"
    assert "unknown" in str(ProtocolVersion(9, 9))


def test_protocol_version_bad_length():
    with pytest.raises(ValueError):
        ProtocolVersion.from_bytes(b"\x03")


def test_random_is_32_bytes_and_unique_per_instance():
    a, b = Random(), Random()
    assert len(a.to_bytes()) == 32
    assert a.random != b.random  # previously, random was a class attribute and had the same value


def test_random_roundtrip_and_validation():
    r = Random.from_bytes(bytes(range(32)))
    assert r.to_bytes() == bytes(range(32))
    with pytest.raises(ValueError):
        Random.from_bytes(b"short")
    with pytest.raises(ValueError):
        Random(b"123", b"x" * 28)


def test_cipher_suites_encoding():
    data = CipherSuites((0xC02F, 0x009C)).to_bytes()
    assert data == b"\x00\x04\xc0\x2f\x00\x9c"


def test_default_cipher_suites_start_with_original_three():
    assert DEFAULT_CIPHER_SUITES[:3] == (0xC02F, 0xC02B, 0x009C)
    assert CipherSuites().to_bytes()[:2] == (2 * len(DEFAULT_CIPHER_SUITES)).to_bytes(2, "big")


def test_cipher_suite_name():
    assert cipher_suite_name(0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert cipher_suite_name(0xDEAD) == "unknown (0xDEAD)"
