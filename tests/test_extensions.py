import pytest

from extensions import (
    build_extensions,
    extension_name,
    parse_extensions,
    server_name,
)


def test_server_name_layout():
    data = server_name("a.io")
    # type 0, len, list_len, name_type 0, name_len, name
    assert data == b"\x00\x00\x00\x09\x00\x07\x00\x00\x04a.io"


def test_build_extensions_prefix_and_parse():
    block = build_extensions("example.com")
    assert int.from_bytes(block[:2], "big") == len(block) - 2
    types = [t for t, _ in parse_extensions(block[2:])]
    assert types == [0x0000, 0x000A, 0x000B, 0x000D]


def test_build_extensions_without_host_has_no_sni():
    types = [t for t, _ in parse_extensions(build_extensions(None)[2:])]
    assert 0x0000 not in types


def test_idna_host():
    assert "xn--" in server_name("пример.рф").decode("latin1")


def test_parse_extensions_truncated():
    with pytest.raises(ValueError):
        parse_extensions(b"\x00\x0a\x00\x05\x00")
    with pytest.raises(ValueError):
        parse_extensions(b"\x00\x0a")


def test_extension_name():
    assert extension_name(0xFF01) == "renegotiation_info"
    assert extension_name(0x1234) == "0x1234"
