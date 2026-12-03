//! `EnrolledCircuit`: the plain check over the limit tree. Some key enrolled there signed the
//! challenge; nothing else.
//!
//! `LimitCircuit` (limit.rs) without the epoch, the counter and the token: the same signature checks
//! and the same leaf, `H_leaf(commitment(qx, qy), H_secret(secret))`, in the same tree. The secret
//! stays private and is used only to make the leaf, so a proof says nothing about which device made it,
//! and two proofs of one device have nothing in common.
//!
//! Why not `PopCircuit` over the credential tree: only keys that came through App Attest enroll in
//! the limit tree, so this proves that an attested app's key signed. And why not `LimitCircuit` with an
//! epoch made up per check: its token would be one more public value, and a verifier that chose the
//! epoch could give two checks the same one and link them by it.
//!
//! Private: everything `PopCircuit` keeps private, with the path in the limit tree, and `secret`.
//! Public: `[challenge_hi, challenge_lo, limit_root]`, the shape of `PopCircuit`'s; its own keys.

use crate::circuit::{vega_circuit, PopWitness};
use crate::limit::synthesize_enrolled;
use crate::poseidon;
use crate::{Engine_, Scalar};
use bellpepper_core::{num::AllocatedNum, ConstraintSystem, SynthesisError};
use ff::Field;
use vega_prover::traits::circuit::VegaCircuit;

/// All witness data for one proof. Built by `api::EnrolledInputs::witness`.
#[derive(Clone, Debug)]
pub struct EnrolledWitness {
  /// The assertion, with the Merkle path in the limit tree.
  pub pop: PopWitness,
  pub secret: Scalar,
}

impl EnrolledWitness {
  /// Shape-only witness for setup; see `PopWitness::dummy`.
  pub fn dummy(depth: usize) -> Self {
    EnrolledWitness { pop: PopWitness::dummy(depth), secret: Scalar::ZERO }
  }

  /// The leaf this witness's key and secret make: the same as `LimitWitness::leaf`.
  pub fn leaf(&self) -> Scalar {
    poseidon::limit_leaf(poseidon::commitment(self.pop.qx, self.pop.qy), poseidon::secret_commitment(self.secret))
  }

  /// The limit tree's root this witness's path leads to.
  pub fn root(&self) -> Scalar {
    self.pop.root_from(self.leaf())
  }

  pub fn public_values(&self) -> Vec<Scalar> {
    let [hi, lo] = PopWitness::challenge_halves(&self.pop.challenge);
    vec![hi, lo, self.root()]
  }
}

#[derive(Clone, Debug)]
pub struct EnrolledCircuit {
  pub w: EnrolledWitness,
}

impl EnrolledCircuit {
  /// All constraints. Public inputs are allocated in the order of `public_values`.
  pub fn synthesize_all<CS: ConstraintSystem<Scalar>>(&self, cs: &mut CS) -> Result<(), SynthesisError> {
    synthesize_enrolled(cs, &self.w.pop, self.w.secret).map(|_| ())
  }
}

vega_circuit!(EnrolledCircuit, |c: &EnrolledCircuit| c.w.public_values());
