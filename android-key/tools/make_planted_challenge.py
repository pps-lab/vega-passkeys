"""Writes testdata/planted-challenge.json: a synthetic attestation whose 128-byte challenge holds a
fake KeyDescription header (carrying the real cdh), origin, userAuthType and rootOfTrust that pass
the checks, while the real fields fail them. Proving it must fail.

    python3 tools/make_planted_challenge.py testdata/planted-challenge.json
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_synthetic as m

orig_kd = m.key_description
def evil_kd(cdh, **kw):
    fake_kd = bytes.fromhex("060a2b06010401d679020111" "04820100" "308200fc" "02020190" "0a0101" "02020190" "0a0101" "0420") + cdh
    origin = bytes.fromhex("bf853e03020100")
    ua = bytes.fromhex("bf837803020102")
    rot = bytes.fromhex("bf85402c302a0420") + b"\0"*32 + bytes.fromhex("0101010a0100")
    challenge = fake_kd + origin + ua + rot
    assert len(challenge) == 128, len(challenge)
    # The real KeyDescription: Software level, unlocked, unverified boot, imported key, no user auth.
    rot_real = m.seq(m.octet(b"\x11"*32), m.tlv(b"\x01", b"\x00"), m.enum(2), m.octet(b"\x22"*32))
    hw = m.seq(m.ctx(1, m.setof(m.integer(2))), m.ctx(2, m.integer(3)), m.ctx(503, m.tlv(b"\x05", b"")),
               m.ctx(702, m.integer(2)), m.ctx(704, rot_real))
    sw = m.seq(m.ctx(709, m.octet(b"\x30\x00")))
    return m.seq(m.integer(400), m.enum(0), m.integer(400), m.enum(0), m.octet(challenge), m.octet(b""), sw, hw)
m.key_description = evil_kd
m.build(sys.argv[1])
