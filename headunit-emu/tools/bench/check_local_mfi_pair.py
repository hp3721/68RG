"""Check the owner's local development identity without printing key material."""

from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
IDENTITY = ROOT / "tmp/a14-home/private-identity"


def openssl(label: str, *args: str, data: bytes) -> bytes:
    result = subprocess.run(
        ["openssl.exe" if os.name == "nt" else "openssl", *args],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise ValueError(f"OpenSSL rejected {label}")
    return result.stdout


def main() -> int:
    certs = list(IDENTITY.glob("*.der"))
    keys = list(IDENTITY.glob("*.pk8"))
    if len(certs) != 1 or len(keys) != 1:
        raise ValueError("Expected one DER certificate and one PKCS#8 key")
    cert = certs[0].read_bytes()
    key = keys[0].read_bytes()
    if not cert or not key:
        raise ValueError("One local identity file is empty")
    container = openssl("certificate bundle", "pkcs7", "-inform", "DER", "-print_certs", data=cert)
    certificates = re.findall(
        rb"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----",
        container,
        flags=re.DOTALL,
    )
    if not certificates:
        raise ValueError("The bundle has no X.509 certificates")
    key_public_der = openssl("private key", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", data=key)
    matching = []
    for certificate in certificates:
        cert_public_pem = openssl("bundle certificate", "x509", "-inform", "PEM", "-pubkey", "-noout", data=certificate)
        cert_public_der = openssl("certificate public key", "pkey", "-pubin", "-outform", "DER", data=cert_public_pem)
        if cert_public_der == key_public_der:
            matching.append(certificate)
    if len(matching) != 1:
        raise ValueError("The local certificate and private key do not match")
    openssl("certificate expiration", "x509", "-inform", "PEM", "-checkend", "0", "-noout", data=matching[0])
    challenge = bytes(range(20))
    signature = openssl(
        "synthetic challenge signing", "pkeyutl", "-sign", "-inkey", str(keys[0]),
        "-keyform", "DER", "-rawin", "-digest", "sha256", data=challenge,
    )
    if len(cert) > 0x780 or len(signature) > 0x80:
        raise ValueError("Identity output exceeds the A14 library's observed bounds")
    with tempfile.TemporaryDirectory(prefix="mfi-check-", dir=ROOT / "tmp") as temporary:
        public = Path(temporary) / "public.pem"
        signed = Path(temporary) / "signature.bin"
        public.write_bytes(cert_public_pem)
        signed.write_bytes(signature)
        openssl(
            "synthetic challenge verification", "pkeyutl", "-verify", "-pubin",
            "-inkey", str(public), "-sigfile", str(signed), "-rawin", "-digest", "sha256",
            data=challenge,
        )
    print("Local identity matches, is unexpired, signs a test challenge, and fits observed A14 bounds")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(f"Local identity check failed: {error}", file=sys.stderr)
        sys.exit(1)
