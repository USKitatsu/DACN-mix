#!/usr/bin/env python3
"""
scripts/generate_webhook_tls.py - Sinh chứng chỉ TLS tự ký (Self-Signed X.509 v3) cho Webhook Receiver.
Gắn SAN IP:192.168.56.1 (và 127.0.0.1, DNS:localhost) để Wazuh Manager trên Ubuntu xác thực TLS an toàn.
"""

import argparse
import ipaddress
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate_self_signed_cert(
    cert_path: str = "certs/webhook_cert.pem",
    key_path: str = "certs/webhook_key.pem",
    hosts: Optional[List[str]] = None,
    days: int = 365,
    force: bool = False,
) -> Tuple[Path, Path]:
    """Sinh cặp khóa RSA-2048 và chứng chỉ X.509 v3 tự ký gắn SAN IP/DNS."""
    cert_file = Path(cert_path)
    key_file = Path(key_path)

    if cert_file.exists() and key_file.exists() and not force:
        return cert_file, key_file

    cert_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.parent.mkdir(parents=True, exist_ok=True)

    target_hosts = hosts or [os.getenv("WEBHOOK_HOST", "192.168.56.1"), "127.0.0.1", "localhost"]
    san_entries: List[x509.GeneralName] = []
    seen = set()
    for h in target_hosts:
        val = (h or "").strip()
        if not val or val in seen:
            continue
        seen.add(val)
        try:
            ip_obj = ipaddress.ip_address(val)
            san_entries.append(x509.IPAddress(ip_obj))
        except ValueError:
            san_entries.append(x509.DNSName(val))

    if ipaddress.ip_address("127.0.0.1") not in [e.value for e in san_entries if isinstance(e, x509.IPAddress)]:
        san_entries.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    if "localhost" not in [e.value for e in san_entries if isinstance(e, x509.DNSName)]:
        san_entries.append(x509.DNSName("localhost"))

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "soc-agent-webhook"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AI SOC Defense Lab"),
    ])

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

    key_file.write_bytes(key_bytes)
    try:
        os.chmod(key_file, 0o600)
    except Exception:
        pass
    cert_file.write_bytes(cert_bytes)
    return cert_file, key_file


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="Sinh chứng chỉ TLS tự ký cho AI SOC Webhook Server")
    parser.add_argument("--cert", default=os.getenv("WEBHOOK_TLS_CERT", "certs/webhook_cert.pem"), help="Đường dẫn file certificate PEM")
    parser.add_argument("--key", default=os.getenv("WEBHOOK_TLS_KEY", "certs/webhook_key.pem"), help="Đường dẫn file private key PEM")
    parser.add_argument("--host", default=os.getenv("WEBHOOK_HOST", "192.168.56.1"), help="IP/Hostname đưa vào SAN (mặc định: 192.168.56.1)")
    parser.add_argument("--days", type=int, default=365, help="Thời hạn hiệu lực (ngày)")
    parser.add_argument("--force", action="store_true", help="Ghi đè nếu chứng chỉ đã tồn tại")
    args = parser.parse_args()

    existed = Path(args.cert).exists() and Path(args.key).exists()
    cert_file, key_file = generate_self_signed_cert(
        cert_path=args.cert,
        key_path=args.key,
        hosts=[args.host, "127.0.0.1", "localhost"],
        days=args.days,
        force=args.force,
    )
    action_lbl = "Đã sinh mới" if (args.force or not existed) else "Đã tồn tại (giữ nguyên)"
    print(f"✅ [{action_lbl}] TLS Certificate: {cert_file}")
    print(f"🔐 Private Key: {key_file} (KHÔNG chia sẻ hoặc đưa lên Git)")


if __name__ == "__main__":
    main()
