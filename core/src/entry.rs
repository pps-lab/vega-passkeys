//! `EntryCircuit`: an event entry's signature, with the device's entry hash as a public output.
//!
//! An event lets each device in once (proof-of-person's device-hash.md). The server keeps
//!
//!   N      = SHA-256( BLOCK ‖ platform ‖ E ‖ x ‖ y )        the device's nullifier for this event
//!   stored = HMAC-SHA-256(server key, N)
//!
//! where `BLOCK` is `"verena/device-entry/v1"` zero-padded to 64 bytes, `platform` is one byte (2 for
//! iOS), `E = SHA-256("verena/event/v1" ‖ 0x00 ‖ event id)` and (x, y) the P-256 key, 32 bytes each,
//! big-endian. This circuit proves N for a registered key: the server can't make the HMAC part in a
//! circuit, but N is all the device has to show.
//!
//! The signature is the one the app already sends with an entry, so one Face ID covers both: its
//! clientDataJSON is `{"type":"verena.enter","challenge":"…"}`, which keeps it apart from a proof's
//! (`webauthn.get`). Both types are 12 characters, so the challenge sits where `PopCircuit` reads it.
//!
//! Private: everything `PopCircuit` keeps private (the key, the signature, the path in the credential tree).
//! Public: `[challenge_hi, challenge_lo, merkle_root, event_hi, event_lo, n_hi, n_lo]`, each 32-byte value
//! as two 128-bit big-endian halves.
//!
//! Checks: parts 1–3 of `PopCircuit` with the `verena.enter` prefix, part 4 (the key's commitment is in
//! the tree), then
//! 5. (x, y) as 256 bits each, the canonical encoding (below the field modulus, so one key has one N);
//! 6. N is SHA-256 of the bytes above, under the public E.

use crate::circuit::{inputize_lc, synthesize_membership, synthesize_signature_with_prefix, vega_circuit, PopWitness, CDJ_PREFIX};
use crate::gadgets::{alloc_byte_bits, bits_to_lc};
use crate::poseidon::{hash2_gadget, scalar_to_be_bytes, TAG_COMMITMENT};
use crate::{Engine_, Scalar};
use bellpepper::gadgets::sha256::sha256 as sha256_gadget;
use bellpepper_core::{boolean::Boolean, num::AllocatedNum, ConstraintSystem, SynthesisError};
use vega_prover::traits::circuit::VegaCircuit;

/// clientDataJSON of an entry signature, up to its challenge.
pub const ENTRY_CDJ_PREFIX: &[u8] = b"{\"type\":\"verena.enter\",\"challenge\":\"";
const _: () = assert!(ENTRY_CDJ_PREFIX.len() == CDJ_PREFIX.len());

/// The first block of N's preimage: a constant, so the circuit's first SHA-256 compression folds away.
pub const DEVICE_ENTRY_BLOCK: [u8; 64] = {
  let tag = b"verena/device-entry/v1";
  let mut b = [0u8; 64];
  let mut i = 0;
  while i < tag.len() {
    b[i] = tag[i];
    i += 1;
  }
  b
};

/// `platform` in N: the only one with registered keys.
pub const PLATFORM_IOS: u8 = 2;

/// Length of N's preimage: block, platform, E, x, y.
pub const NULLIFIER_INPUT_LEN: usize = 64 + 1 + 32 + 32 + 32;

/// All witness data for one entry proof. Built by `api::EntryInputs::witness`.
#[derive(Clone, Debug)]
pub struct EntryWitness {
  /// The entry signature (`verena.enter`), with the Merkle path in the credential tree.
  pub pop: PopWitness,
  /// E, the event's tag.
  pub event_tag: [u8; 32],
}

/// The two 128-bit big-endian halves of a 32-byte value, as field elements.
pub fn halves(bytes: &[u8; 32]) -> [Scalar; 2] {
  PopWitness::challenge_halves(bytes)
}

/// N for a key, as the server computes it.
pub fn nullifier(event_tag: &[u8; 32], qx: &Scalar, qy: &Scalar) -> [u8; 32] {
  use sha2::Digest;
  let mut h = sha2::Sha256::new();
  h.update(DEVICE_ENTRY_BLOCK);
  h.update([PLATFORM_IOS]);
  h.update(event_tag);
  h.update(scalar_to_be_bytes(qx));
  h.update(scalar_to_be_bytes(qy));
  h.finalize().into()
}

impl EntryWitness {
  /// Shape-only witness for setup; see `PopWitness::dummy`.
  pub fn dummy(depth: usize) -> Self {
    let mut pop = PopWitness::dummy(depth);
    pop.cdj[..ENTRY_CDJ_PREFIX.len()].copy_from_slice(ENTRY_CDJ_PREFIX);
    EntryWitness { pop, event_tag: [0; 32] }
  }

  pub fn nullifier(&self) -> [u8; 32] {
    nullifier(&self.event_tag, &self.pop.qx, &self.pop.qy)
  }

  pub fn public_values(&self) -> Vec<Scalar> {
    let [hi, lo] = PopWitness::challenge_halves(&self.pop.challenge);
    let [e_hi, e_lo] = halves(&self.event_tag);
    let [n_hi, n_lo] = halves(&self.nullifier());
    vec![hi, lo, self.pop.root(), e_hi, e_lo, n_hi, n_lo]
  }
}

#[derive(Clone, Debug)]
pub struct EntryCircuit {
  pub w: EntryWitness,
}

/// 256 MSB-first bits that are `num`'s canonical big-endian encoding.
fn be_bits<CS: ConstraintSystem<Scalar>>(cs: CS, num: &AllocatedNum<Scalar>) -> Result<Vec<Boolean>, SynthesisError> {
  // Strict: the bits are below the modulus, so no second encoding of the same coordinate exists.
  let mut bits = num.to_bits_le_strict(cs)?;
  assert_eq!(bits.len(), 256, "a P-256 coordinate is 256 bits");
  bits.reverse();
  Ok(bits)
}

/// Inputizes 256 MSB-first bits as two 128-bit halves.
fn inputize_halves<CS: ConstraintSystem<Scalar>>(cs: &mut CS, name: &str, bits: &[Boolean]) -> Result<(), SynthesisError> {
  assert_eq!(bits.len(), 256);
  let (hi_lc, hi_val) = bits_to_lc::<CS>(&bits[..128]);
  let (lo_lc, lo_val) = bits_to_lc::<CS>(&bits[128..]);
  inputize_lc(cs.namespace(|| format!("{name} hi")), hi_lc, hi_val)?;
  inputize_lc(cs.namespace(|| format!("{name} lo")), lo_lc, lo_val)
}

fn constant_bits(bytes: &[u8]) -> impl Iterator<Item = Boolean> + '_ {
  bytes.iter().flat_map(|byte| (0..8).rev().map(move |i| Boolean::constant((byte >> i) & 1 == 1)))
}

impl EntryCircuit {
  /// All constraints. Public inputs are allocated in the order of `public_values`.
  pub fn synthesize_all<CS: ConstraintSystem<Scalar>>(&self, cs: &mut CS) -> Result<(), SynthesisError> {
    let w = &self.w;
    let (qx, qy) = synthesize_signature_with_prefix(cs, &w.pop, ENTRY_CDJ_PREFIX)?;

    // 4. The key is a registered one.
    let leaf = hash2_gadget(cs.namespace(|| "commitment"), TAG_COMMITMENT, &qx, &qy)?;
    let root = synthesize_membership(cs, leaf, &w.pop.path, &w.pop.indices)?;
    root.inputize(cs.namespace(|| "merkle root"))?;

    // E, public.
    let event_bits = alloc_byte_bits(cs.namespace(|| "event"), &w.event_tag)?;
    inputize_halves(cs, "event", &event_bits)?;

    // 5–6. N over the key in the tree.
    let mut input: Vec<Boolean> = constant_bits(&DEVICE_ENTRY_BLOCK).chain(constant_bits(&[PLATFORM_IOS])).collect();
    input.extend(event_bits);
    input.extend(be_bits(cs.namespace(|| "qx bits"), &qx)?);
    input.extend(be_bits(cs.namespace(|| "qy bits"), &qy)?);
    assert_eq!(input.len(), NULLIFIER_INPUT_LEN * 8);
    let n_bits = sha256_gadget(cs.namespace(|| "nullifier"), &input)?;
    inputize_halves(cs, "nullifier", &n_bits)
  }
}

vega_circuit!(EntryCircuit, |c: &EntryCircuit| c.w.public_values());

/// The event's tag E from its id, as the server makes it.
pub fn event_tag(event_id: &str) -> [u8; 32] {
  use sha2::Digest;
  let mut h = sha2::Sha256::new();
  h.update(b"verena/event/v1\0");
  h.update(event_id.as_bytes());
  h.finalize().into()
}
