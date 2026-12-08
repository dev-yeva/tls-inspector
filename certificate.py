import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa


@dataclass(slots=True)
class CertificateInfo:
    subject: str
    issuer: str
    serial: int
    not_before: datetime
    not_after: datetime
    signature_algorithm: str
    public_key: str
    san_dns: list[str]
    is_ca: bool
    sha256: str

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) > self.not_after

    def is_not_yet_valid(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) < self.not_before

    def days_left(self, now: datetime | None = None) -> int:
        return (self.not_after - (now or datetime.now(UTC))).days

    def matches_host(self, host: str) -> bool:
        return hostname_matches(host, self.san_dns)


def describe_public_key(key) -> str:
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size} bit"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size} bit"
    return type(key).__name__


def hostname_matches(host: str, patterns: list[str]) -> bool:
    """Matches a hostname against SAN (RFC 6125): '*' replaces exactly one leftmost label."""
    host = host.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*."):
            head, _, tail = host.partition(".")
            if head and tail == pattern[2:]:
                return True
    return False


def parse_certificate(der: bytes) -> CertificateInfo:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_dns = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san_dns = []
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        is_ca = bc.value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    sig = cert.signature_hash_algorithm
    sig_name = (
        cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
    )
    if sig is not None and sig.name not in sig_name.lower():
        sig_name = f"{sig_name} ({sig.name})"
    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=cert.serial_number,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        signature_algorithm=sig_name,
        public_key=describe_public_key(cert.public_key()),
        san_dns=list(san_dns),
        is_ca=is_ca,
        sha256=hashlib.sha256(der).hexdigest(),
    )
