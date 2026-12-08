from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization

from certificate import hostname_matches, parse_certificate
from tests.conftest import make_cert


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def test_parse_certificate_fields():
    cert, _, _ = make_cert(cn="example.test", sans=("example.test", "*.example.test"))
    info = parse_certificate(der(cert))
    assert info.subject == "CN=example.test"
    assert info.issuer == info.subject and info.self_signed
    assert info.san_dns == ["example.test", "*.example.test"]
    assert info.public_key == "RSA 2048 bit"
    assert "sha256" in info.signature_algorithm.lower()
    assert len(info.sha256) == 64
    assert info.serial == cert.serial_number
    assert not info.is_ca


def test_validity_helpers():
    cert, _, _ = make_cert(days=10)
    info = parse_certificate(der(cert))
    now = datetime.now(timezone.utc)
    assert not info.is_expired() and not info.is_not_yet_valid()
    assert 8 <= info.days_left() <= 10
    assert info.is_expired(now + timedelta(days=11))
    assert info.is_not_yet_valid(now - timedelta(days=5))


def test_expired_cert():
    cert, _, _ = make_cert(days=-1, start_offset_days=-10)
    assert parse_certificate(der(cert)).is_expired()


def test_cert_without_san():
    cert, _, _ = make_cert(sans=())
    assert parse_certificate(der(cert)).san_dns == []


def test_invalid_der():
    with pytest.raises(ValueError):
        parse_certificate(b"not a cert")


@pytest.mark.parametrize(
    "host,patterns,expected",
    [
        ("example.com", ["example.com"], True),
        ("EXAMPLE.com.", ["example.COM"], True),
        ("www.example.com", ["*.example.com"], True),
        ("example.com", ["*.example.com"], False),
        ("a.b.example.com", ["*.example.com"], False),
        ("evil.com", ["example.com"], False),
        ("example.com", [], False),
    ],
)
def test_hostname_matches(host, patterns, expected):
    assert hostname_matches(host, patterns) is expected
