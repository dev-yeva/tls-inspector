import datetime
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_cert(cn="localhost", sans=("localhost",), days=30, start_offset_days=-1):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=start_offset_days))
        .not_valid_after(now + datetime.timedelta(days=days))
    )
    if sans:  # newer cryptography versions disallow an empty SAN
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    cert = builder.sign(key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert, cert_pem, key_pem


@pytest.fixture(scope="session")
def cert_files(tmp_path_factory):
    cert, cert_pem, key_pem = make_cert()
    d = tmp_path_factory.mktemp("certs")
    (d / "cert.pem").write_bytes(cert_pem)
    (d / "key.pem").write_bytes(key_pem)
    return cert, str(d / "cert.pem"), str(d / "key.pem")


class TLSServer:
    """A local TLS server using stdlib ssl; accepts connections in a background thread."""

    def __init__(
        self, certfile, keyfile, max_version=ssl.TLSVersion.TLSv1_2, ciphers=None
    ):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.maximum_version = max_version
        if ciphers:
            self.ctx.set_ciphers(ciphers)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(3)
                with self.ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError):
                pass  # our client closes the connection after ServerHelloDone

    def close(self):
        self._stop = True
        self.sock.close()


@pytest.fixture
def tls_server(cert_files):
    _, certfile, keyfile = cert_files
    server = TLSServer(certfile, keyfile)
    yield server
    server.close()


@pytest.fixture
def make_server(cert_files):
    servers = []

    def factory(**kwargs):
        _, certfile, keyfile = cert_files
        s = TLSServer(certfile, keyfile, **kwargs)
        servers.append(s)
        return s

    yield factory
    for s in servers:
        s.close()
