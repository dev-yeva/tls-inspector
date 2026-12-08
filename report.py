from certificate import CertificateInfo, parse_certificate
from inspector import InspectionResult, is_ip

OBSOLETE_VERSIONS = {(3, 0), (3, 1), (3, 2)}


def _fmt_dt(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def format_certificate(index: int, info: CertificateInfo, host: str | None = None) -> list[str]:
    role = "leaf" if index == 0 else ("CA" if info.is_ca else "intermediate")
    lines = [
        f"  [{index}] ({role})",
        f"      Subject:     {info.subject}",
        f"      Issuer:      {info.issuer}",
        f"      Serial:      {info.serial:x}",
        f"      Valid from:  {_fmt_dt(info.not_before)}",
        f"      Valid until: {_fmt_dt(info.not_after)}",
        f"      Signature:   {info.signature_algorithm}",
        f"      Public key:  {info.public_key}",
    ]
    if info.san_dns:
        lines.append(f"      SAN (DNS):   {', '.join(info.san_dns)}")
    lines.append(f"      SHA-256:     {info.sha256}")
    warnings = []
    if info.is_expired():
        warnings.append("certificate EXPIRED")
    elif info.is_not_yet_valid():
        warnings.append("certificate is not valid yet")
    elif info.days_left() < 14:
        warnings.append(f"expires in {info.days_left()} days")
    if info.self_signed:
        warnings.append("self-signed")
    if index == 0 and host and not is_ip(host) and not info.matches_host(host):
        warnings.append(f"hostname {host!r} does not match certificate")
    for w in warnings:
        lines.append(f"      !! {w}")
    return lines


def format_report(result: InspectionResult) -> str:
    sh = result.server_hello
    lines = [
        f"TLS inspection of {result.host}:{result.port}",
        f"Checked domain: {result.check_name}",
        "",
        f"Protocol:      {result.version}",
        f"Cipher suite:  {result.cipher_suite} (0x{result.cipher_suite_id:04X})",
        f"Compression:   {'none' if sh.compression_method == 0 else sh.compression_method}",
        f"Session ID:    {sh.session_id.hex() or '(empty)'}",
        f"Extensions:    {', '.join(result.extension_names) or '(none)'}",
    ]
    if (sh.protocol_version.major, sh.protocol_version.minor) in OBSOLETE_VERSIONS:
        lines.append(f"!! {result.version} is obsolete and insecure")
    lines += ["", f"Certificate chain ({len(result.certificates)}):"]
    if not result.certificates:
        lines.append("  (server sent no certificates)")
    for i, der in enumerate(result.certificates):
        try:
            lines += format_certificate(i, parse_certificate(der), result.check_name)
        except ValueError as e:
            lines.append(f"  [{i}] unparseable certificate: {e}")
    return "\n".join(lines)
