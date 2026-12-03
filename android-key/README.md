# Android Key Attestation prover

A zero-knowledge proof that a WebAuthn `android-key` attestation comes from a genuine, locked
Android phone with a hardware-backed key, without revealing the phone's certificates. Built on
the same pinned [vega-prover](https://github.com/microsoft/vega-prover) as `../core`, with its own
circuit. proof-of-person runs the prover in the browser (`public/android-key-zk/`) and the
verifier in Node (`android-key/zk/`).

## Statement

Public: `cdh = SHA-256(clientDataJSON)`, the P-256 key of cert [2] (Google's "Droid CA3"; certs
[2..] are checked outside the circuit), and a time window [start, end] the server issues with the
challenge. Private: cert [0] (leaf), cert [1], `attStmt.sig`, `authData` (including its rpIdHash).

- `attStmt.sig` verifies under the leaf key over `SHA-256(authData ‖ cdh)`; UP and UV are set, BE
  and BS are clear. authData's rpIdHash is not checked: cdh ties the attestation to
  clientDataJSON, whose origin and challenge the verifier checks itself.
- cert [0] verifies under cert [1]'s key, cert [1] under key2. cert [1]'s validity overlaps the
  time window.
- In the leaf's KeyDescription: attestationChallenge = cdh; attestation and KeyMint security levels
  are TEE or StrongBox; origin GENERATED; userAuthType ≠ 0; purpose includes SIGN; no
  noAuthRequired; rootOfTrust has deviceLocked and verifiedBootState Verified; the attesting app is
  Google Play Services with Google's signing digest.

Every field and both keys are reached by a DER walk anchored at byte 0 of each signed certificate
(`walk.rs`), so nothing can be planted in the caller-chosen challenge bytes. `statement.rs` has
the full list of checks.

Not covered: revocation of cert [0] and cert [1] (their serials are private; RKP certificates
expire after about 15 days), factory-provisioned chains, P-384/RSA chains, and DER the walk does
not support (`walk.rs`). The circuit, the gadgets vendored from
[zk-cred-vega](https://github.com/sirosfoundation/zk-cred-vega) and Vega itself are unaudited.

## Layout

```
circuit/    circuit (step = SHA-256 compressions over a shared table; core = statement.rs),
            witness building from the attestationObject, setup/prove/verify (api.rs)
wasm/       browser prover (LiveProver) and Node verifier (Verifier)
scripts/    wasm builds, and copying them into a proof-of-person checkout
testdata/   Pixel 7 / Android 17 attestation, a synthetic vector, the planted-challenge vector
tools/      DER inspector and test vector generators (Python)
figures/    what the proof covers
```

## Build and test

From this directory, after `../scripts/fetch-vega-prover.sh`:

```sh
cargo test --release -p android-key
RAYON_NUM_THREADS=4 cargo run --release -p android-key --example bench -- testdata/output-vector.json 10
cargo run --release -p android-key --example emit_bundle -- testdata/output-vector.json out.json   # verifier test fixture
scripts/build-for-verena.sh <proof-of-person checkout>
```

The wasm builds need `nightly-2026-10-20` with `rust-src` (threaded build), the
`wasm32-unknown-unknown` target, wasm-opt, and the wasm-bindgen CLI matching `../Cargo.lock`.
`tools/convert_vector.py` turns a WebAuthn registration dump into a test vector.

## Performance

| | 1 thread | 4 threads | 10 threads |
|---|---:|---:|---:|
| Prove, native (Apple M4) | 516 ms | 183 ms | 154 ms |
| Prove, Pixel 7 Chrome | | 2.6–3.1 s | |

Proof 95.9 kB; native verify 23 ms, Node verifier 0.27 s; about 490 MB of wasm memory on the
phone; 1.8 MB wasm per build. Setup is deterministic, so clients derive the keys instead of
downloading them.
