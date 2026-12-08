import socket
import ssl
import threading

import pytest

from certificate import parse_certificate
from inspector import InspectionResult, ProtocolError, TLSAlert, inspect
from main import main, parse_target
from report import format_report


def test_inspect_local_server(tls_server, cert_files):
    cert, _, _ = cert_files
    result = inspect("localhost", tls_server.port, timeout=5)
    assert isinstance(result, InspectionResult)
    assert str(result.version) == "TLS 1.2"
    assert result.cipher_suite.startswith("TLS_ECDHE_RSA_WITH_")  # RSA certificate
    assert len(result.certificates) == 1
    info = parse_certificate(result.certificates[0])
    assert info.subject == "CN=localhost"
    assert info.matches_host("localhost")


def test_inspect_picks_chacha_when_server_forces_it(make_server):
    server = make_server(ciphers="ECDHE-RSA-CHACHA20-POLY1305")
    result = inspect("localhost", server.port)
    assert result.cipher_suite_id == 0xCCA8
    assert result.cipher_suite == "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"


def test_tls13_only_server_sends_alert(make_server):
    ctx_server = make_server()
    ctx_server.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx_server.ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    with pytest.raises(TLSAlert) as exc:
        inspect("localhost", ctx_server.port)
    assert exc.value.description in (70, 40)  # protocol_version / handshake_failure


def test_server_closing_connection():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    with pytest.raises((EOFError, ConnectionError)):
        inspect("127.0.0.1", port, timeout=2)
    srv.close()


def test_server_sending_garbage_record():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.recv(4096)
        conn.sendall(b"\x17\x03\x03\x00\x01x")  # application_data вместо handshake
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    with pytest.raises(ProtocolError):
        inspect("127.0.0.1", port, timeout=2)
    srv.close()


def test_report_contents(tls_server):
    text = format_report(inspect("localhost", tls_server.port))
    assert "Protocol:      TLS 1.2" in text
    assert "Cipher suite:  TLS_ECDHE_RSA_WITH_" in text
    assert "Subject:     CN=localhost" in text
    assert "SAN (DNS):   localhost" in text
    assert "self-signed" in text
    assert "SHA-256:" in text


def test_report_warns_on_hostname_mismatch(tls_server):
    result = inspect("localhost", tls_server.port)
    result.host = "other.example"
    assert "does not match certificate" in format_report(result)


@pytest.mark.parametrize(
    "target,expected",
    [
        ("example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("https://example.com/path?x=1", ("example.com", 443)),
        ("https://example.com:444/", ("example.com", 444)),
    ],
)
def test_parse_target(target, expected):
    assert parse_target(target) == expected


@pytest.mark.parametrize("bad", ["host:abc", "host:0", "host:70000", ":443"])
def test_parse_target_invalid(bad):
    with pytest.raises(ValueError):
        parse_target(bad)


def test_cli_success(tls_server, capsys):
    assert main([f"localhost:{tls_server.port}"]) == 0
    out = capsys.readouterr().out
    assert "TLS 1.2" in out and "CN=localhost" in out


def test_cli_connection_refused(capsys):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # closing the socket should make the port refuse connections
    assert main([f"127.0.0.1:{port}", "-t", "1"]) == 1
    assert "cannot connect" in capsys.readouterr().err


def test_cli_bad_target():
    with pytest.raises(SystemExit) as e:
        main(["host:abc"])
    assert e.value.code == 2


def record_sni(seen):
    def callback(sock, name, ctx):
        seen["sni"] = name  # returning None means success

    return callback


def test_domain_flag_sets_sni_and_check_name(make_server):
    server = make_server()
    seen = {}
    server.ctx.sni_callback = record_sni(seen)
    result = inspect("127.0.0.1", server.port, server_name="demo.example")
    assert seen["sni"] == "demo.example"
    assert result.check_name == "demo.example"
    text = format_report(result)
    assert "Checked domain: demo.example" in text
    assert "does not match certificate" in text  # в сертификате только localhost


def test_ip_without_domain_sends_no_sni_and_no_name_warning(make_server):
    server = make_server()
    seen = {}
    server.ctx.sni_callback = record_sni(seen)
    result = inspect("127.0.0.1", server.port)
    assert seen["sni"] is None
    assert "does not match certificate" not in format_report(result)


def test_cli_domain_flag(tls_server, capsys):
    assert main(["127.0.0.1:%d" % tls_server.port, "--domain", "localhost"]) == 0
    out = capsys.readouterr().out
    assert "Checked domain: localhost" in out
    assert "does not match certificate" not in out
