"""Converts a WebAuthn registration dump into the vector format the prover reads.

Accepts JSON with `clientDataJSON` and `attestationObject` (base64url or base64) at the top
level or under `response` / `credential.response`. Writes {clientDataJSON, attestationObject}
as base64url; cert [2]'s key is read from x5c[2] by the prover.
"""
import base64, json, sys


def b64(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_"))


def find(d):
    for path in ([], ["response"], ["credential", "response"], ["credential"], ["registration", "response"]):
        x = d
        try:
            for k in path:
                x = x[k]
        except (KeyError, TypeError):
            continue
        if isinstance(x, dict) and "clientDataJSON" in x and "attestationObject" in x:
            return x
    raise SystemExit("no clientDataJSON/attestationObject found; keys: %s" % list(d))


src, dst = sys.argv[1], sys.argv[2]
d = json.load(open(src))
r = find(d)
out = {
    "clientDataJSON": base64.urlsafe_b64encode(b64(r["clientDataJSON"])).rstrip(b"=").decode(),
    "attestationObject": base64.urlsafe_b64encode(b64(r["attestationObject"])).rstrip(b"=").decode(),
}
json.dump(out, open(dst, "w"), indent=2)
print("wrote", dst)
