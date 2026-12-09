#!/usr/bin/env python3
"""Mutual-TLS demo: request /administration without and with the client cert.

Windows curl.exe (Schannel) fails the client-certificate handshake with nginx
(SEC_E_INTERNAL_ERROR), so the demo uses Python's OpenSSL-based ssl module,
the same stack as purple-team-suite.py.

Usage (from the waf-lab folder):
    python scripts\\mtls-demo.py
    python scripts\\mtls-demo.py --waf https://192.168.50.1 --certs waf\\certs
"""

import argparse
import http.client
import ssl
import sys
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse


def fetch_status(waf_url: str, path: str, cert: Optional[Path], key: Optional[Path]) -> str:
    """Return the HTTP status for GET path, or a short error description."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # lab CA is self-signed; we demo client auth, not server auth
    if cert and key:
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    parsed = urlparse(waf_url)
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=ctx, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        status = str(resp.status)
        if status == "403":
            # Name who blocked it: nginx's mTLS gate vs. a ModSecurity/WAF block.
            body = resp.read(300).decode("utf-8", "replace")
            reason = "mTLS gate" if "Zero-Trust mTLS" in body else "WAF block, not mTLS (IP rate-limited/banned?)"
            status += f" [{reason}]"
        return status
    except (OSError, ssl.SSLError) as exc:
        return f"error ({exc})"
    finally:
        conn.close()


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    default_certs = Path(__file__).resolve().parent.parent / "waf" / "certs"
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--waf", default="https://192.168.50.1", help="WAF base URL")
    parser.add_argument("--certs", type=Path, default=default_certs, help="folder with client.crt and client.key")
    parser.add_argument("--path", default="/administration", help="protected path to request")
    args = parser.parse_args()

    cert, key = args.certs / "client.crt", args.certs / "client.key"
    if not cert.is_file() or not key.is_file():
        print(f"Missing {cert} or {key}. Run scripts\\laptop-demo-prep.ps1 first.")
        return 1

    no_cert = fetch_status(args.waf, args.path, None, None)
    with_cert = fetch_status(args.waf, args.path, cert, key)
    print(f"no cert   {no_cert}   (expect 403)")
    print(f"with cert {with_cert}   (expect 200)")
    return 0 if no_cert.startswith("403 [mTLS") and with_cert == "200" else 1


if __name__ == "__main__":
    sys.exit(main())
