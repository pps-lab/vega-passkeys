//! The plain check over the limit tree: satisfiable for honest witnesses, and for nothing else.
//! Proving tests are slow in debug; run with --release.
mod common;

use bellpepper_core::test_cs::TestConstraintSystem;
use pop_vega::api::{self, scalar_to_hex, EnrolledInputs, LimitInputs};
use pop_vega::circuit::{PopCircuit, TREE_DEPTH};
use pop_vega::enrolled::{EnrolledCircuit, EnrolledWitness};
use pop_vega::limit::{LimitCircuit, LimitWitness};
use pop_vega::Scalar;

const SECRET: u64 = 0x5ec2e7;

/// Inputs whose path (the fixture's siblings) is read from the limit leaf.
fn inputs() -> EnrolledInputs {
  EnrolledInputs { pop: common::fixture().inputs, secret: scalar_to_hex(&Scalar::from(SECRET)) }
}

fn witness() -> EnrolledWitness {
  inputs().witness().unwrap()
}

fn unsatisfied(w: EnrolledWitness) -> Option<String> {
  let mut cs = TestConstraintSystem::<Scalar>::new();
  EnrolledCircuit { w }.synthesize_all(&mut cs).expect("synthesis");
  cs.which_is_unsatisfied().map(String::from)
}

/// Public inputs as the circuit allocated them (input 0 is the constant one).
fn circuit_publics(w: EnrolledWitness) -> (TestConstraintSystem<Scalar>, Vec<String>) {
  let mut cs = TestConstraintSystem::<Scalar>::new();
  EnrolledCircuit { w }.synthesize_all(&mut cs).unwrap();
  let publics = cs.scalar_inputs()[1..].iter().map(scalar_to_hex).collect();
  (cs, publics)
}

/// The limit witness of the same key, secret and path.
fn limit_witness() -> LimitWitness {
  LimitInputs { pop: common::fixture().inputs, secret: scalar_to_hex(&Scalar::from(SECRET)), epoch: scalar_to_hex(&api::epoch_from_label("event/1")), counter: 0, limit: 1 }
    .witness()
    .unwrap()
}

#[test]
fn an_honest_check_satisfies() {
  assert_eq!(unsatisfied(witness()), None);
}

#[test]
fn public_values_are_the_challenge_and_the_limit_root() {
  let w = witness();
  let expected: Vec<String> = w.public_values().iter().map(scalar_to_hex).collect();
  let (cs, publics) = circuit_publics(w.clone());
  assert!(cs.is_satisfied());
  assert_eq!(publics, expected);
  // What a verifier recomputes: all of them, as for the plain circuit, with the limit tree's root.
  assert_eq!(publics, api::expected_public_values(&common::fixture().challenge, &w.root()));
}

#[test]
fn the_leaf_and_root_are_the_limit_trees() {
  let w = witness();
  let limited = limit_witness();
  assert_eq!(w.leaf(), limited.leaf());
  assert_eq!(w.root(), limited.root());
  // Not the credential tree's: that leaf has no secret.
  assert_ne!(w.root(), w.pop.root());
}

#[test]
fn every_public_input_is_bound() {
  for path in ["limit root/input variable"] {
    let (mut cs, _) = circuit_publics(witness());
    cs.set(path, Scalar::from(77u64));
    assert!(!cs.is_satisfied(), "{path} is free");
  }
  let (cs, publics) = circuit_publics(witness());
  assert!(cs.is_satisfied());
  assert_eq!(publics.len(), 3);
}

#[test]
fn the_secret_wires_are_bound() {
  for path in ["secret/num", "zero/num"] {
    let (mut cs, _) = circuit_publics(witness());
    cs.set(path, Scalar::from(1u64));
    assert!(!cs.is_satisfied(), "{path} is free");
  }
}

#[test]
fn another_secret_is_another_leaf() {
  let honest = witness();
  let mut other = honest.clone();
  other.secret += Scalar::from(1u64);
  assert_eq!(unsatisfied(other.clone()), None);
  assert_ne!(other.root(), honest.root());
}

#[test]
fn another_key_fails_or_is_another_leaf() {
  let honest = witness();
  let mut other = honest.clone();
  other.pop = common::fixture_with(&[8u8; 32], [42u8; 32], 5).inputs.witness().unwrap();
  assert_ne!(other.leaf(), honest.leaf());
  let mut mixed = honest;
  mixed.pop.qx = other.pop.qx;
  mixed.pop.qy = other.pop.qy;
  assert!(unsatisfied(mixed).is_some());
}

#[test]
fn tampered_signature_fails() {
  let mut w = witness();
  w.pop.r += 1;
  assert!(unsatisfied(w).is_some());
}

#[test]
fn shape_is_witness_independent_and_smaller_than_the_limit_circuit() {
  let count = |c: &dyn Fn(&mut TestConstraintSystem<Scalar>)| {
    let mut cs = TestConstraintSystem::<Scalar>::new();
    c(&mut cs);
    (cs.num_constraints(), cs.num_inputs())
  };
  let dummy = count(&|cs| EnrolledCircuit { w: EnrolledWitness::dummy(TREE_DEPTH) }.synthesize_all(cs).unwrap());
  assert_eq!(dummy, count(&|cs| EnrolledCircuit { w: witness() }.synthesize_all(cs).unwrap()));
  let limit = count(&|cs| LimitCircuit { w: limit_witness() }.synthesize_all(cs).unwrap());
  let plain = count(&|cs| PopCircuit { w: common::fixture().inputs.witness().unwrap() }.synthesize_all(cs).unwrap());
  assert!(dummy.0 < limit.0);
  println!("enrolled circuit: {dummy:?}, limit circuit: {limit:?}, plain circuit: {plain:?}");
}

#[test]
fn prove_and_verify_roundtrip() {
  let (pk, vk) = api::setup_enrolled(TREE_DEPTH).unwrap();
  let w = witness();
  let expected: Vec<String> = w.public_values().iter().map(scalar_to_hex).collect();
  let t = std::time::Instant::now();
  let out = api::prove_enrolled(&pk, w).unwrap();
  println!("enrolled prove: {:?}, proof: {} bytes", t.elapsed(), out.proof.len());
  let t = std::time::Instant::now();
  assert_eq!(api::verify(&vk, &out.proof).unwrap(), expected);
  println!("enrolled verify: {:?}", t.elapsed());

  // Its key accepts neither the plain circuit's proofs nor the limit circuit's, and theirs not its.
  let (plain_pk, plain_vk) = api::setup().unwrap();
  assert!(api::verify(&plain_vk, &out.proof).is_err());
  let plain = api::prove(&plain_pk, common::fixture().inputs.witness().unwrap()).unwrap();
  assert!(api::verify(&vk, &plain.proof).is_err());
  let (limit_pk, limit_vk) = api::setup_limit(TREE_DEPTH).unwrap();
  assert!(api::verify(&limit_vk, &out.proof).is_err());
  let limited = api::prove_limit(&limit_pk, limit_witness()).unwrap();
  assert!(api::verify(&vk, &limited.proof).is_err());
}
