"""Build a synthetic android-key WebAuthn attestation with the structure of a Pixel RKP chain.

All keys are generated here, so the vector is self-consistent but not trusted by anything.
It is used for development and tests until (and next to) the real Pixel 7 vector.

Output: testdata/synthetic.json with base64url `clientDataJSON` and `attestationObject`,
and hex `rootCaPublicKey` (the fake "Droid CA3" key, i.e. cert [2]'s key).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return b"\x81" + bytes([n])
    return b"\x82" + n.to_bytes(2, "big")


def tlv(tag: bytes, value: bytes) -> bytes:
    return tag + der_len(len(value)) + value


def integer(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, "big")
    return tlv(b"\x02", b)


def enum(v: int) -> bytes:
    return tlv(b"\x0a", bytes([v]))


def octet(b: bytes) -> bytes:
    return tlv(b"\x04", b)


def seq(*items: bytes) -> bytes:
    return tlv(b"\x30", b"".join(items))


def setof(*items: bytes) -> bytes:
    return tlv(b"\x31", b"".join(sorted(items)))


def ctx(tag: int, inner: bytes) -> bytes:
    """[tag] EXPLICIT, high-tag-number form as Keymaster uses."""
    if tag < 31:
        t = bytes([0xA0 | tag])
    else:
        enc = []
        n = tag
        enc.append(n & 0x7F)
        n >>= 7
        while n:
            enc.append(0x80 | (n & 0x7F))
            n >>= 7
        t = bytes([0xBF]) + bytes(reversed(enc))
    return tlv(t, inner)


def key_description(challenge: bytes, *, sec_level=1, version=200, user_auth_type=2) -> bytes:
    app_id = seq(
        setof(seq(octet(b"com.google.android.gms"), integer(250000000))),
        setof(octet(hashlib.sha256(b"gms signing cert").digest())),
    )
    sw = seq(
        ctx(701, integer(1731320000000)),
        ctx(709, octet(app_id)),
    )
    rot = seq(
        octet(hashlib.sha256(b"verified boot key").digest()),
        tlv(b"\x01", b"\xff"),  # deviceLocked TRUE
        enum(0),  # Verified
        octet(hashlib.sha256(b"vbmeta digest").digest()),
    )
    hw = seq(
        ctx(1, setof(integer(2), integer(3))),  # purpose sign, verify
        ctx(2, integer(3)),  # EC
        ctx(3, integer(256)),
        ctx(5, setof(integer(4))),  # SHA-256
        ctx(10, integer(1)),  # P-256
        ctx(504, integer(user_auth_type)),
        ctx(505, integer(0)),
        ctx(702, integer(0)),  # origin GENERATED
        ctx(704, rot),
        ctx(705, integer(150000)),
        ctx(706, integer(202410)),
        ctx(718, integer(20241105)),
        ctx(719, integer(20241105)),
    )
    return seq(
        integer(version), enum(sec_level), integer(version), enum(sec_level),
        octet(challenge), octet(b""), sw, hw,
    )


def name(cn: str, extra=()) -> x509.Name:
    return x509.Name([*extra, x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def build(out_path: str, *, seed: int = 0, rp_id="localhost", origin="http://localhost:8080") -> None:
    now = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc)
    k2 = ec.generate_private_key(ec.SECP256R1())  # fake Droid CA3
    k1 = ec.generate_private_key(ec.SECP256R1())  # fake RKP device key
    k0 = ec.generate_private_key(ec.SECP256R1())  # credential key

    challenge = os.urandom(32)
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": b64u(challenge), "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    cdh = hashlib.sha256(client_data).digest()

    c2 = (
        x509.CertificateBuilder()
        .subject_name(name("Droid CA3", [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google LLC")]))
        .issuer_name(name("Droid CA2", [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google LLC")]))
        .public_key(k2.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=300))
        .not_valid_after(now + datetime.timedelta(days=300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(k2, hashes.SHA256())
    )
    c1 = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google LLC"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Pixel 7"),
            x509.NameAttribute(NameOID.COMMON_NAME, "e18c4f2ca699739a" * 2),
        ]))
        .issuer_name(c2.subject)
        .public_key(k1.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=15))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, False, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(k1.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k2.public_key()), critical=False)
        .sign(k2, hashes.SHA256())
    )
    kd = key_description(cdh)
    c0 = (
        x509.CertificateBuilder()
        .subject_name(name("Android Keystore Key"))
        .issuer_name(c1.subject)
        .public_key(k0.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2048, 1, 1, tzinfo=datetime.timezone.utc))
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"), kd), critical=False)
        .sign(k1, hashes.SHA256())
    )

    # authenticatorData with attested credential data (COSE EC2 key).
    pub = k0.public_key().public_numbers()
    cose = (
        b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + pub.x.to_bytes(32, "big")
        + b"\x22\x58\x20" + pub.y.to_bytes(32, "big")
    )
    cred_id = os.urandom(65)
    auth_data = (
        hashlib.sha256(rp_id.encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big")
        + bytes.fromhex("b93fd961f2e6462fb12282002247de78") + len(cred_id).to_bytes(2, "big") + cred_id + cose
    )
    sig = k0.sign(auth_data + cdh, ec.ECDSA(hashes.SHA256()))

    def cbor_bytes(b: bytes) -> bytes:
        n = len(b)
        if n < 24:
            return bytes([0x40 | n]) + b
        if n < 256:
            return b"\x58" + bytes([n]) + b
        return b"\x59" + n.to_bytes(2, "big") + b

    def cbor_text(s: str) -> bytes:
        b = s.encode()
        assert len(b) < 24
        return bytes([0x60 | len(b)]) + b

    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    x5c = [der(c0), der(c1), der(c2)]
    att_stmt = (
        b"\xa3" + cbor_text("alg") + b"\x26" + cbor_text("sig") + cbor_bytes(sig)
        + cbor_text("x5c") + bytes([0x80 | len(x5c)]) + b"".join(cbor_bytes(c) for c in x5c)
    )
    att_obj = (
        b"\xa3" + cbor_text("fmt") + cbor_text("android-key") + cbor_text("attStmt") + att_stmt
        + cbor_text("authData") + cbor_bytes(auth_data)
    )
    k2pub = k2.public_key().public_numbers()
    out = {
        "note": "SYNTHETIC vector: self-generated keys mimicking a Pixel RKP chain. Not a real device.",
        "rpId": rp_id,
        "origin": origin,
        "clientDataJSON": b64u(client_data),
        "attestationObject": b64u(att_obj),
        "rootCaPublicKey": (k2pub.x.to_bytes(32, "big") + k2pub.y.to_bytes(32, "big")).hex(),
    }
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {out_path}: authData={len(auth_data)} tbs0={len(c0.tbs_certificate_bytes)} "
          f"tbs1={len(c1.tbs_certificate_bytes)}")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "testdata/synthetic.json")
