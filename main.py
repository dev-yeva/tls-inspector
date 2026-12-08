import argparse
import socket
import sys
from urllib.parse import urlsplit

from inspector import ProtocolError, TLSAlert, inspect
from report import format_report


def parse_target(target: str) -> tuple[str, int]:
    if "://" not in target:
        target = f"//{target}"

    parsed = urlsplit(target)

    if not parsed.hostname:
        raise ValueError(f"bad target: {target!r}")

    try:
        port = parsed.port or 443
    except ValueError:
        raise ValueError(f"bad target: {target!r}")

    return parsed.hostname, port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Displays the server's TLS version, cipher suite, and certificates."
    )
    parser.add_argument("target", nargs="?", default="example.com", help="host[:port]")
    parser.add_argument(
        "-d",
        "--domain",
        help="domain for SNI and certificate validation (defaults to the host from target); "
        "useful when target is an IP address",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=5.0, help="connection timeout in seconds"
    )
    args = parser.parse_args(argv)

    try:
        host, port = parse_target(args.target)
        result = inspect(host, port, args.timeout, args.domain)
    except ValueError as e:
        parser.error(str(e))
    except socket.gaierror:
        parser.error(f"could not resolve hostname: {args.target!r}")
    except TimeoutError:
        parser.error("connection timed out")
    except OSError as e:
        parser.error(f"connection failed: {e}")
    except TLSAlert as e:
        parser.error(f"error: {e}")
    except (ProtocolError, EOFError) as e:
        parser.error(f"error: protocol error: {e}")

    print(format_report(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
