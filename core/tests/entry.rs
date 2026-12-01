//! The entry circuit: satisfiable for an honest entry signature, with N as the server computes it.
//! Proving tests are slow in debug; run with --release.
mod common;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bellpepper_core::test_cs::TestConstraintSystem;
use pop_vega::api::{self, scalar_to_hex, EntryInputs};
use pop_vega::circuit::TREE_DEPTH;
use pop_vega::entry::{event_tag, nullifier, EntryCircuit, EntryWitness, DEVICE_ENTRY_BLOCK};
use pop_vega::{poseidon, Scalar};

const EVENT: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

/// The clientDataJSON the iOS app signs for an entry (AppAttestAuthenticator.signAssertion).
fn entry_cdj(challenge: [u8; 32]) -> String {
  format!(r#"{{"type":"verena.enter","challenge":"{}"}}"#, URL_SAFE_NO_PAD.encode(challenge))
}

fn inputs_with_cdj(cdj: String) -> EntryInputs {
  let f = common::fixture_with_cdj(&[7u8; 32], [42u8; 32], 5, 0x05, TREE_DEPTH, cdj);
  EntryInputs { pop: f.inputs, event_tag: URL_SAFE_NO_PAD.encode(event_tag(EVENT)) }
}

fn inputs() -> EntryInputs {
  inputs_with_cdj(entry_cdj([42u8; 32]))
}

fn witness() -> EntryWitness {
  inputs().witness().unwrap()
}

fn synthesized(w: EntryWitness) -> (TestConstraintSystem<Scalar>, Vec<String>) {
  let mut cs = TestConstraintSystem::<Scalar>::new();
  EntryCircuit { w }.synthesize_all(&mut cs).expect("synthesis");
  let publics = cs.scalar_inputs()[1..].iter().map(scalar_to_hex).collect();
  (cs, publics)
}

#[test]
fn matches_the_servers_hash() {
  // device-entry/hash.js: deviceNullifier({ platform: 'ios', eventId: 'e1', x: 32 × 01, y: 32 × 02 }), and eventTag('e1').
  let e = event_tag("e1");
  assert_eq!(hex::encode(e), "e2843580c7443310bf881a7815517f90f2cb9c772c13364e3364e9a793c709c4");
  let x = poseidon::scalar_from_be_bytes(&[1u8; 32]).unwrap();
  let y = poseidon::scalar_from_be_bytes(&[2u8; 32]).unwrap();
  assert_eq!(hex::encode(nullifier(&e, &x, &y)), "03306f28e0957944e8c0469ff16a4b933950878a8b35341732a9dcaba436bcc5");
  assert_eq!(&DEVICE_ENTRY_BLOCK[..22], b"verena/device-entry/v1");
  assert!(DEVICE_ENTRY_BLOCK[22..].iter().all(|&b| b == 0));
}

#[test]
fn honest_entry_satisfies() {
  let (cs, _) = synthesized(witness());
  assert_eq!(cs.which_is_unsatisfied(), None);
  println!("entry circuit: {} constraints", cs.num_constraints());
}

#[test]
fn public_values_match_the_wires() {
  let w = witness();
  let expected: Vec<String> = w.public_values().iter().map(scalar_to_hex).collect();
  let (cs, publics) = synthesized(w.clone());
  assert!(cs.is_satisfied());
  assert_eq!(publics, expected);
  // What the verifier recomputes: everything but N, which it reads back and compares with its own.
  let want = api::expected_entry_public_values(&[42u8; 32], &w.pop.root(), &event_tag(EVENT));
  assert_eq!(publics[..5], want[..]);
  assert_eq!(api::entry_nullifier(&publics).unwrap(), nullifier(&event_tag(EVENT), &w.pop.qx, &w.pop.qy));
}

#[test]
fn only_an_entry_signature() {
  // A proof's clientDataJSON (webauthn.get) is not an entry's, and the other way round.
  assert!(inputs_with_cdj(common::client_data_json([42u8; 32])).witness().is_err());
  let f = common::fixture_with_cdj(&[7u8; 32], [42u8; 32], 5, 0x05, TREE_DEPTH, common::client_data_json([42u8; 32]));
  let mut w = witness();
  w.pop = f.inputs.witness().unwrap();
  let (cs, _) = synthesized(w);
  assert!(!cs.is_satisfied(), "a webauthn.get signature must not make an entry proof");
  // And an entry signature is no plain proof's.
  assert!(inputs().pop.witness().is_err());
}

#[test]
fn every_public_input_is_bound() {
  let (cs, publics) = synthesized(witness());
  assert!(cs.is_satisfied());
  assert_eq!(publics.len(), 7);
  // Another value on the input and on its own wire together: only the computation behind it can object.
  for name in ["event hi", "event lo", "nullifier hi", "nullifier lo"] {
    let (mut cs, _) = synthesized(witness());
    cs.set(&format!("{name}/num/num"), Scalar::from(77u64));
    cs.set(&format!("{name}/input/input variable"), Scalar::from(77u64));
    assert_eq!(cs.which_is_unsatisfied(), Some(format!("{name}/num == lc").as_str()), "{name} is free");
  }
}

#[test]
fn another_event_is_another_nullifier() {
  let a = witness();
  let mut b = a.clone();
  b.event_tag = event_tag("another event");
  let (cs, _) = synthesized(b.clone());
  assert!(cs.is_satisfied());
  assert_ne!(a.nullifier(), b.nullifier());
}

#[test]
#[ignore = "slow: cargo test --release -- --ignored"]
fn prove_and_verify_roundtrip() {
  let (pk, vk) = api::setup_entry(TREE_DEPTH).unwrap();
  let w = witness();
  let n = w.nullifier();
  let out = api::prove_entry(&pk, w.clone()).unwrap();
  let publics = api::verify(&vk, &out.proof).unwrap();
  assert_eq!(publics, out.public_values);
  assert_eq!(api::entry_nullifier(&publics).unwrap(), n);
  println!("entry proof: {} bytes", out.proof.len());
  // The plain circuit's keys don't take it.
  let (_, plain_vk) = api::setup().unwrap();
  assert!(api::verify(&plain_vk, &out.proof).is_err());
}

#[test]
#[ignore = "benchmark: cargo test --release -p pop-vega --test entry bench -- --ignored --nocapture"]
fn bench_against_plain() {
  use std::time::Instant;
  let ms = |t: Instant| t.elapsed().as_secs_f64() * 1000.0;
  let t = Instant::now();
  let (plain_pk, _) = api::setup().unwrap();
  let plain_setup = ms(t);
  let t = Instant::now();
  let (entry_pk, _) = api::setup_entry(TREE_DEPTH).unwrap();
  let entry_setup = ms(t);
  let plain_w = common::fixture().inputs.witness().unwrap();
  let entry_w = witness();
  let (mut plain, mut entry) = (vec![], vec![]);
  for _ in 0..7 {
    let t = Instant::now();
    api::prove(&plain_pk, plain_w.clone()).unwrap();
    plain.push(ms(t));
    let t = Instant::now();
    api::prove_entry(&entry_pk, entry_w.clone()).unwrap();
    entry.push(ms(t));
  }
  let median = |v: &mut Vec<f64>| {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
  };
  let (p, e) = (median(&mut plain), median(&mut entry));
  println!("setup  plain {plain_setup:.0} ms  entry {entry_setup:.0} ms");
  println!("prove  plain {p:.0} ms  entry {e:.0} ms  ({:+.0}%)", (e / p - 1.0) * 100.0);
}
