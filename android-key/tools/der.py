"""Minimal DER walker for Android Key Attestation certificates.

Used to locate fields (with byte offsets) in a certificate's TBSCertificate,
to inspect them and build test vectors.
"""

from __future__ import annotations

import dataclasses
import hashlib
import sys

ATTEST_OID = bytes.fromhex("060a2b06010401d679020111")  # 1.3.6.1.4.1.11129.2.1.17
P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200 04".replace(" ", "")
)


@dataclasses.dataclass
class Tlv:
    tag: int  # full tag bytes as int (multi-byte tags concatenated)
    tag_bytes: bytes
    start: int  # offset of first tag byte
    hdr_len: int
    length: int

    @property
    def value_start(self) -> int:
        return self.start + self.hdr_len

    @property
    def end(self) -> int:
        return self.value_start + self.length

    @property
    def constructed(self) -> bool:
        return bool(self.tag_bytes[0] & 0x20)

    @property
    def tag_class(self) -> int:
        return self.tag_bytes[0] >> 6

    @property
    def tag_number(self) -> int:
        if self.tag_bytes[0] & 0x1F != 0x1F:
            return self.tag_bytes[0] & 0x1F
        n = 0
        for b in self.tag_bytes[1:]:
            n = (n << 7) | (b & 0x7F)
        return n


def read_tlv(buf: bytes, off: int) -> Tlv:
    start = off
    t0 = buf[off]
    off += 1
    tag_bytes = bytes([t0])
    if t0 & 0x1F == 0x1F:
        while True:
            b = buf[off]
            off += 1
            tag_bytes += bytes([b])
            if not b & 0x80:
                break
    l0 = buf[off]
    off += 1
    if l0 < 0x80:
        length = l0
    else:
        n = l0 & 0x7F
        if n == 0 or n > 4:
            raise ValueError(f"unsupported length form at {start}")
        length = int.from_bytes(buf[off : off + n], "big")
        off += n
    tlv = Tlv(int.from_bytes(tag_bytes, "big"), tag_bytes, start, off - start, length)
    if tlv.end > len(buf):
        raise ValueError(f"TLV at {start} overruns buffer")
    return tlv


def children(buf: bytes, parent: Tlv) -> list[Tlv]:
    out = []
    off = parent.value_start
    while off < parent.end:
        t = read_tlv(buf, off)
        out.append(t)
        off = t.end
    if off != parent.end:
        raise ValueError("children overrun parent")
    return out


@dataclasses.dataclass
class Cert:
    der: bytes
    tbs: bytes
    sig_alg: bytes
    sig_r: int | None
    sig_s: int | None
    spki: bytes
    spki_off_in_tbs: int
    ext_off_in_tbs: int | None  # offset of the attestation extension OID inside TBS
    key_desc_off_in_tbs: int | None  # offset of KeyDescription SEQUENCE inside TBS
    pub_xy: bytes | None  # 64 bytes for P-256


def parse_cert(der: bytes) -> Cert:
    cert = read_tlv(der, 0)
    tbs_t, alg_t, sig_t = children(der, cert)
    tbs = der[tbs_t.start : tbs_t.end]
    # signature: BIT STRING 00 || DER(SEQ{r,s}) for ECDSA
    sig_val = der[sig_t.value_start + 1 : sig_t.end]
    r = s = None
    try:
        seq = read_tlv(sig_val, 0)
        ri, si = children(sig_val, seq)
        r = int.from_bytes(sig_val[ri.value_start : ri.end], "big")
        s = int.from_bytes(sig_val[si.value_start : si.end], "big")
    except Exception:
        pass
    # walk TBS fields
    tbs_root = read_tlv(tbs, 0)
    fields = children(tbs, tbs_root)
    idx = 0
    if fields[0].tag_bytes == b"\xa0":
        idx = 1  # version
    # serial, sigalg, issuer, validity, subject, spki
    spki_t = fields[idx + 5]
    spki = tbs[spki_t.start : spki_t.end]
    pub = None
    if spki.startswith(P256_SPKI_PREFIX) and len(spki) == len(P256_SPKI_PREFIX) + 64:
        pub = spki[len(P256_SPKI_PREFIX) :]
    ext_off = kd_off = None
    for f in fields[idx + 6 :]:
        if f.tag_bytes == b"\xa3":
            exts_seq = read_tlv(tbs, f.value_start)
            for ext in children(tbs, exts_seq):
                parts = children(tbs, ext)
                oid = tbs[parts[0].start : parts[0].end]
                if oid == ATTEST_OID:
                    ext_off = ext.start
                    octet = parts[-1]
                    kd_off = octet.value_start
    return Cert(der, tbs, der[alg_t.start : alg_t.end], r, s, spki, spki_t.start, ext_off, kd_off, pub)


TAGS = {
    1: "purpose", 2: "algorithm", 3: "keySize", 5: "digest", 6: "padding", 10: "ecCurve",
    200: "rsaPublicExponent", 203: "mgfDigest", 303: "rollbackResistance", 305: "earlyBootOnly",
    400: "activeDateTime", 401: "originationExpireDateTime", 402: "usageExpireDateTime",
    503: "noAuthRequired", 504: "userAuthType", 505: "authTimeout", 506: "allowWhileOnBody",
    507: "trustedUserPresenceRequired", 508: "trustedConfirmationRequired",
    509: "unlockedDeviceRequired", 600: "allApplications", 601: "applicationId",
    701: "creationDateTime", 702: "origin", 703: "rollbackResistant", 704: "rootOfTrust",
    705: "osVersion", 706: "osPatchLevel", 709: "attestationApplicationId",
    710: "attestationIdBrand", 711: "attestationIdDevice", 712: "attestationIdProduct",
    713: "attestationIdSerial", 714: "attestationIdImei", 715: "attestationIdMeid",
    716: "attestationIdManufacturer", 717: "attestationIdModel", 718: "vendorPatchLevel",
    719: "bootPatchLevel", 720: "deviceUniqueAttestation", 723: "attestationIdSecondImei",
    724: "moduleHash",
}


@dataclasses.dataclass
class KeyDesc:
    off: int  # offset of KeyDescription in TBS
    attestation_version: int
    attestation_security_level: int
    keymaster_version: int
    keymaster_security_level: int
    challenge: bytes
    challenge_off: int  # offset of the challenge OCTET STRING header in TBS
    sw_enforced: dict[int, Tlv]
    hw_enforced: dict[int, Tlv]
    sw_range: tuple[int, int]
    hw_range: tuple[int, int]
    root_of_trust: dict | None


def _int(buf: bytes, t: Tlv) -> int:
    return int.from_bytes(buf[t.value_start : t.end], "big", signed=True)


def parse_key_description(tbs: bytes, off: int) -> KeyDesc:
    kd = read_tlv(tbs, off)
    f = children(tbs, kd)
    sw = {c.tag_number: c for c in children(tbs, f[6])}
    hw = {c.tag_number: c for c in children(tbs, f[7])}
    rot = None
    if 704 in hw:
        inner = read_tlv(tbs, hw[704].value_start)
        rc = children(tbs, inner)
        rot = {
            "verifiedBootKey": tbs[rc[0].value_start : rc[0].end],
            "deviceLocked": tbs[rc[1].value_start] != 0,
            "verifiedBootState": _int(tbs, rc[2]),
            "verifiedBootHash": tbs[rc[3].value_start : rc[3].end] if len(rc) > 3 else None,
            "off": hw[704].start,
            "bytes": tbs[hw[704].start : hw[704].end],
        }
    return KeyDesc(
        off=off,
        attestation_version=_int(tbs, f[0]),
        attestation_security_level=_int(tbs, f[1]),
        keymaster_version=_int(tbs, f[2]),
        keymaster_security_level=_int(tbs, f[3]),
        challenge=tbs[f[4].value_start : f[4].end],
        challenge_off=f[4].start,
        sw_enforced=sw,
        hw_enforced=hw,
        sw_range=(f[6].start, f[6].end),
        hw_range=(f[7].start, f[7].end),
        root_of_trust=rot,
    )


def describe(path_or_bytes, name="") -> None:
    der = path_or_bytes if isinstance(path_or_bytes, bytes) else open(path_or_bytes, "rb").read()
    c = parse_cert(der)
    print(f"{name}: der={len(der)} tbs={len(c.tbs)} sha_blocks={(len(c.tbs) + 8) // 64 + 1} "
          f"spki_off={c.spki_off_in_tbs} p256={c.pub_xy is not None} ext_off={c.ext_off_in_tbs}")
    if c.key_desc_off_in_tbs is not None:
        k = parse_key_description(c.tbs, c.key_desc_off_in_tbs)
        print(f"  attVer={k.attestation_version} attSL={k.attestation_security_level} "
              f"kmVer={k.keymaster_version} kmSL={k.keymaster_security_level} "
              f"chal_len={len(k.challenge)} chal_off={k.challenge_off}")
        print("  sw:", sorted(TAGS.get(t, t) for t in k.sw_enforced))
        print("  hw:", sorted(TAGS.get(t, t) for t in k.hw_enforced))
        if k.root_of_trust:
            r = k.root_of_trust
            print(f"  rot: locked={r['deviceLocked']} state={r['verifiedBootState']} bytes={r['bytes'][:12].hex()}...")
        print("  hdr:", c.tbs[k.off : k.challenge_off + 2].hex())


if __name__ == "__main__":
    for p in sys.argv[1:]:
        describe(p, p)
        print("  sha256(tbs) =", hashlib.sha256(parse_cert(open(p, "rb").read()).tbs).hexdigest()[:16])
