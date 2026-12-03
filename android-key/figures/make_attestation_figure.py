"""Generates figures/attestation-proof.svg: what the zero-knowledge Android check proves, field by
field, in the visual style of the pps-lab.com Apple Reference Image post (reference-image-verifier/
components.css: Helvetica Neue, nested light boxes, 2px radius, the P/S/C/X palette)."""

import html

W = 1120
P, S, C, X = "#2a78d6", "#eb6834", "#1baf7a", "#8a8984"  # proved privately, public input, server, unused
INK, INK2, INK3, LINE, SURF2 = "#1b1b1b", "#494949", "#626262", "#d5d5d5", "#f2f2f2"
SANS = "'Helvetica Neue', Helvetica, Roboto, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"

out = []


def esc(s):
    return html.escape(s, quote=False)


def box(x, y, w, h, stroke=LINE, fill="#fff", dash=None, sw=1):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="2" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def text(x, y, s, size=12, weight="normal", color=INK, family=SANS, anchor="start", italic=False):
    st = ' font-style="italic"' if italic else ""
    out.append(f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" fill="{color}" text-anchor="{anchor}"{st}>{s}</text>')


def head(x, y, title, sub=None, size=12.5):
    """Bold title followed by a lighter subtitle, like the post's box headings."""
    t = f'<tspan font-weight="bold">{esc(title)}</tspan>'
    if sub:
        t += f'<tspan fill="{INK2}" font-weight="normal">  {esc(sub)}</tspan>'
    text(x, y, t, size=size)


def chip(x, y, label, kind, w=None, note=None):
    """A field: colored left bar and border by category; ✓ when the proof or server checks it."""
    col = {"P": P, "S": S, "C": C, "X": X}[kind]
    w = w or (len(label) * 6.65 + 18 + (len(note) * 5.7 + 8 if note else 0))
    fill = "#fff" if kind != "X" else "url(#hatch)"
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="22" rx="2" fill="{fill}" stroke="{col}" stroke-width="1"/>')
    out.append(f'<rect x="{x}" y="{y}" width="3" height="22" fill="{col}"/>')
    t = f'<tspan font-family="{MONO}" font-size="11" fill="{INK if kind != "X" else INK3}">{esc(label)}</tspan>'
    if note:
        t += f'<tspan font-size="11" fill="{INK2}">  {esc(note)}</tspan>'
    text(x + 9, y + 15, t, size=11)
    return x + w + 6


def legend(x, y, letter, col, label):
    out.append(f'<rect x="{x}" y="{y - 11}" width="14" height="14" rx="2" fill="{col}"/>')
    text(x + 7, y, letter, size=10, weight="bold", color="#fff", anchor="middle")
    text(x + 20, y, esc(label), size=11.5, color=INK2)


def arrow_up(x, y1, y2, label):
    out.append(f'<line x1="{x}" y1="{y1}" x2="{x}" y2="{y2 + 6}" stroke="{INK3}" stroke-width="1"/>')
    out.append(f'<path d="M{x - 4},{y2 + 7} L{x},{y2} L{x + 4},{y2 + 7}" fill="none" stroke="{INK3}" stroke-width="1"/>')
    text(x + 10, (y1 + y2) / 2 + 4, esc(label), size=10.5, color=INK3)


# ---------------------------------------------------------------------------------------------
y = 30
text(20, y, "What the phone proves: zero-knowledge Android hardware check", size=17, weight="bold")
y += 22
text(20, y, "Each field of the WebAuthn android-key attestation, by who checks it. Everything blue stays on the phone.", size=12, color=INK2)
y += 26
legend(20, y, "Z", P, "proved in zero knowledge, private")
legend(260, y, "I", S, "public input to the proof")
legend(450, y, "V", C, "sent and checked by the server in the clear")
out.append(f'<rect x="740" y="{y - 11}" width="14" height="14" rx="2" fill="url(#hatch)" stroke="{X}"/>')
text(760, y, "present, not used", size=11.5, color=INK2)

# ---------------------------------------------------------------------------------------------
# Phone container
PX, PY, PW = 20, y + 20, 720
top = PY
box(PX, PY, PW, 1090, fill=SURF2, stroke=LINE)
head(PX + 12, PY + 22, "On the phone", "navigator.credentials.create() → android-key attestation")

# clientDataJSON
cy = PY + 38
box(PX + 12, cy, PW - 24, 50, stroke=S)
head(PX + 24, cy + 20, "clientDataJSON", "{type, challenge, origin}")
text(PX + 24, cy + 38, "sent in the clear; the server checks type, its single-use challenge and the origin; SHA-256 → cdh, a public input", size=11, color=INK2)

# authenticatorData
ay = cy + 62
box(PX + 12, ay, PW - 24, 92, stroke=P)
head(PX + 24, ay + 20, "authenticatorData", "229 B with cdh: 4 SHA-256 blocks")
cx = PX + 24
cx = chip(cx, ay + 32, "rpIdHash", "P", note="= SHA-256(rpId) ✓")
cx = chip(cx, ay + 32, "flags", "P", note="UP, UV set; BE, BS clear ✓")
cx = chip(cx, ay + 32, "signCount", "X")
chip(cx, ay + 32, "credentialId, COSE key", "X")
text(PX + 24, ay + 78, "signed message = authenticatorData ‖ cdh; cdh pinned as its last 32 bytes by SHA-256's length field ✓", size=11, color=INK2)

# attStmt.sig
sy = ay + 104
box(PX + 12, sy, PW - 24, 30, stroke=P)
head(PX + 24, sy + 20, "attStmt.sig  σ", "ECDSA P-256 over SHA-256(authenticatorData ‖ cdh), verifies under key0 ✓")

# x5c container
xy = sy + 42
box(PX + 12, xy, PW - 24, 860, fill="#fff", stroke=LINE)
head(PX + 24, xy + 22, "attStmt.x5c", "five certificates, leaf first")

# Leaf
LX, LY, LW = PX + 24, xy + 36, PW - 48
box(LX, LY, LW, 450, stroke=P, sw=1.4)
head(LX + 12, LY + 20, "x5c[0]  Leaf: Android Keystore Key", "new for every check; 669 B TBS, 11 SHA-256 blocks")
text(LX + 12, LY + 38, "TBSCertificate, walked as DER from byte 0: every element's tag and length checked, offsets chained ✓", size=11, color=INK2)
cx = LX + 12
for lbl in ["version", "serialNumber", "signature", "issuer", "validity", "subject"]:
    cx = chip(cx, LY + 48, lbl, "X")
cx = LX + 12
cx = chip(cx, LY + 76, "subjectPublicKeyInfo", "P", note="= key0 (P-256) ✓")
chip(cx, LY + 76, "extensions", "P", note="keyUsage, attestation ext")

# KeyDescription
KX, KY, KW = LX + 12, LY + 108, LW - 24
box(KX, KY, KW, 308, stroke=P, fill="#fbfcfe")
head(KX + 10, KY + 18, "KeyDescription", "extension 1.3.6.1.4.1.11129.2.1.17, not critical, 8 fields ✓")
cx = KX + 10
cx = chip(cx, KY + 28, "attestationVersion", "X")
cx = chip(cx, KY + 28, "attestationSecurityLevel", "P", note="TEE or StrongBox ✓")
cx = KX + 10
cx = chip(cx, KY + 56, "keyMintVersion", "X")
cx = chip(cx, KY + 56, "keyMintSecurityLevel", "P", note="TEE or StrongBox ✓")
cx = chip(cx, KY + 56, "uniqueId", "X")
cx = KX + 10
chip(cx, KY + 84, "attestationChallenge", "P", note="exactly 32 bytes = cdh ✓  (binds the leaf to this session)")

# softwareEnforced
SX, SY, SWd = KX + 10, KY + 116, KW - 20
box(SX, SY, SWd, 60, stroke=P)
head(SX + 10, SY + 17, "softwareEnforced", "all items walked; no noAuthRequired ✓", size=11.5)
cx = SX + 10
cx = chip(cx, SY + 28, "attestationApplicationId", "P", note="only com.google.android.gms/gsf, signer f0fd…db83 ✓")
cx = chip(cx, SY + 28, "creationDateTime", "X")
# hardwareEnforced
HX, HY, HW = KX + 10, SY + 70, KW - 20
box(HX, HY, HW, 112, stroke=P)
head(HX + 10, HY + 17, "hardwareEnforced", "all 13 items walked; no noAuthRequired ✓", size=11.5)
cx = HX + 10
cx = chip(cx, HY + 28, "purpose", "P", note="contains SIGN ✓")
cx = chip(cx, HY + 28, "userAuthType", "P", note="≠ 0 ✓")
cx = chip(cx, HY + 28, "origin", "P", note="GENERATED ✓")
cx = HX + 10
cx = chip(cx, HY + 56, "rootOfTrust", "P", note="deviceLocked TRUE, verifiedBootState Verified ✓")
cx = HX + 10
for lbl in ["algorithm", "keySize", "digest", "ecCurve", "authTimeout", "osVersion", "patch levels"]:
    cx = chip(cx, HY + 84, lbl, "X")

text(LX + 12, LY + 436, "signatureValue: ECDSA P-256 over SHA-256(TBS) under key1 ✓", size=11.5, color=INK)

# Device certificate
DX, DY, DW = LX, LY + 490, LW
arrow_up(DX + 40, DY, LY + 450, "issued and signed by")
box(DX, DY, DW, 108, stroke=P, sw=1.4)
head(DX + 12, DY + 20, "x5c[1]  Device key (remote key provisioning)", "valid ~15 days: a device pseudonym; 565 B TBS, 9 blocks")
cx = DX + 12
for lbl in ["serialNumber", "issuer", "subject", "extensions (RKP info)"]:
    cx = chip(cx, DY + 32, lbl, "X")
cx = DX + 12
cx = chip(cx, DY + 60, "validity", "P", note="overlaps [Ts, Te] ✓")
cx = chip(cx, DY + 60, "subjectPublicKeyInfo", "P", note="= key1 ✓")
text(DX + 12, DY + 100, "signatureValue: ECDSA P-256 over SHA-256(TBS) under key2 ✓", size=11.5, color=INK)

# Public certificates
GX, GY = LX, DY + 148
arrow_up(GX + 40, GY, DY + 108, "issued and signed by")
box(GX, GY, DW, 46, stroke=S, sw=1.4)
head(GX + 12, GY + 19, "x5c[2]  Droid CA3", "P-256; its key2 is a public input; sent")
text(GX + 12, GY + 36, "the server verifies it in the clear: CA, valid, not revoked, signed by Droid CA2", size=11, color=INK2)
gy2 = GY + 76
arrow_up(GX + 40, gy2, GY + 46, "issued and signed by")
box(GX, gy2, (DW - 12) / 2, 46, stroke=C, sw=1.4)
head(GX + 12, gy2 + 19, "x5c[3]  Droid CA2", "P-384")
text(GX + 12, gy2 + 36, "CA; key pinned ✓", size=11, color=INK2)
box(GX + (DW + 12) / 2, gy2, (DW - 12) / 2, 46, stroke=C, sw=1.4)
head(GX + (DW + 12) / 2 + 12, gy2 + 19, "x5c[4]  Key Attestation CA1", "root")
text(GX + (DW + 12) / 2 + 12, gy2 + 36, "pinned Google root ✓", size=11, color=INK2)
out.append(f'<line x1="{GX + (DW - 12) / 2}" y1="{gy2 + 23}" x2="{GX + (DW + 12) / 2}" y2="{gy2 + 23}" stroke="{INK3}"/>')

phone_bottom = gy2 + 46 + 24
out[out.index(next(o for o in out if o.startswith(f'<rect x="{PX}" y="{PY}"')))] = (
    f'<rect x="{PX}" y="{PY}" width="{PW}" height="{phone_bottom - PY}" rx="2" fill="{SURF2}" stroke="{LINE}" stroke-width="1"/>')
xbox = next(o for o in out if o.startswith(f'<rect x="{PX + 12}" y="{xy}"'))
out[out.index(xbox)] = f'<rect x="{PX + 12}" y="{xy}" width="{PW - 24}" height="{phone_bottom - 12 - xy}" rx="2" fill="#fff" stroke="{LINE}" stroke-width="1"/>'

# ---------------------------------------------------------------------------------------------
# Right column
RX, RW = 760, W - 780
ry = top


def panel(y, h, stroke, title, sub, lines, fill="#fff"):
    h = 34 + sum(6 if ln == "" else 17 for ln in lines) + 4
    box(RX, y, RW, h, stroke=stroke, fill=fill, sw=1.2)
    head(RX + 12, y + 20, title, sub)
    yy = y + 40
    for ln in lines:
        if ln == "":
            yy += 6
            continue
        text(RX + 12, yy, ln, size=11.5, color=INK2)
        yy += 17
    return y + h + 14


ry = panel(ry, 112, LINE, "Server → phone", None, [
    "challenge (32 B, single use, 2 min)",
    "session window [Ts, Te], rounded to the minute",
    "mode: zero knowledge (default) or ?zk=0",
], fill=SURF2)
ry = panel(ry, 268, P, "Proof π", "Vega, made in the browser", [
    "public inputs: SHA-256(cdj), key2 (x5c[2]),",
    "   SHA-256(rpId), [Ts, Te]",
    "",
    "SHA-256: authData‖cdh, leaf TBS, device TBS",
    "   = 24 blocks in 16 step instances (2 each),",
    "   folded with NeutronNova",
    "core: 3 × ECDSA P-256 (21k constraints),",
    "   DER walks and checks (43k): 64k total",
    "",
    "96 kB; Pixel 7: 2.6–3.1 s on 4 threads",
])
ry = panel(ry, 112, C, "Phone → server", None, [
    "π, clientDataJSON, x5c[2..4] (Google's",
    "public certificates)",
    "server: chain to pinned root, CA2 key pin,",
    "revocation, then Verify(π)  (0.25 s)",
])
ry = panel(ry, 112, P, "Never leaves the phone", None, [
    "authenticatorData, σ, credential ID and key,",
    "x5c[0] (leaf), x5c[1] (device key, serial,",
    "build fingerprint), all KeyDescription values",
    "beyond the checks above",
])
panel(ry, 96, LINE, "Not covered", None, [
    "revocation of x5c[0..1] (private serials;",
    "x5c[1] lives ~15 days); per-device rate limits",
    "(no nullifier); factory-key (non-RKP) phones",
], fill=SURF2)

H = phone_bottom + 30
svg = [
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
    '<defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
    f'<rect width="6" height="6" fill="#fafafa"/><line x1="0" y1="0" x2="0" y2="6" stroke="#d9d8d4" stroke-width="2.5"/></pattern></defs>',
    f'<rect width="{W}" height="{H}" fill="#fafafa"/>',
    *out,
    "</svg>",
]
open(__file__.replace("make_attestation_figure.py", "attestation-proof.svg"), "w").write("\n".join(svg))
print("height", H)
