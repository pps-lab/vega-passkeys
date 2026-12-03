//! Per-predicate negatives: each mutation of the Pixel 7 witness must leave the core
//! unsatisfied at the constraint meant to catch it (bellpepper's TestConstraintSystem names the first
//! unsatisfied constraint). Mutated certificate bytes would also break the signatures; the check
//! here is that the intended rule fails first.

use std::sync::Arc;

use bellpepper_core::{ConstraintSystem, test_cs::TestConstraintSystem};
use android_key::core::{Core, Witness};
use vega_prover::provider::{T256HyraxEngine, pt256::t256};
use vega_prover::traits::circuit::VegaCircuit;

fn first_unsatisfied(w: Witness) -> Option<String> {
  let table = Arc::new(w.table().expect("table"));
  let core = &Core { layout: table.layout.clone(), w: Some(Arc::new(w)), table: Some(table) };
  let mut cs = TestConstraintSystem::<t256::Scalar>::new();
  let shared = <_ as VegaCircuit<T256HyraxEngine>>::shared(core, &mut cs.namespace(|| "shared")).unwrap();
  let pre = <_ as VegaCircuit<T256HyraxEngine>>::precommitted(core, &mut cs.namespace(|| "pre"), &shared).unwrap();
  <_ as VegaCircuit<T256HyraxEngine>>::synthesize(core, &mut cs.namespace(|| "rest"), &shared, &pre, None).unwrap();
  cs.which_is_unsatisfied().map(str::to_string)
}

#[test]
fn each_predicate_fails_at_its_rule() {
  let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/output-vector.json");
  let v = android_key::vector::from_json(&std::fs::read_to_string(p).unwrap()).unwrap();
  let w = Witness::new(&v.attestation, v.key2).unwrap();
  let lp = w.leaf_plan.clone().unwrap();
  let cp = w.cert1_plan.clone().unwrap();
  assert_eq!(first_unsatisfied(w.clone()), None, "the honest witness satisfies every rule");

  let mut cases: Vec<(&str, Witness, &str)> = Vec::new();
  let auth = |at: usize, val: u8| {
    let mut x = w.clone();
    x.auth_msg[at] = val;
    x
  };
  let leaf = |at: usize, val: u8| {
    let mut x = w.clone();
    x.tbs0[at] = val;
    x
  };
  cases.push(("UV clear", auth(32, 0x41), "pre/UV/"));
  cases.push(("UP clear", auth(32, 0x44), "pre/UP/"));
  cases.push(("BE set", auth(32, 0x4d), "pre/BE clear/"));
  cases.push(("BS set", auth(32, 0x55), "pre/BS clear/"));
  cases.push(("attestation level Software", leaf(lp.kd_fields[1] + 2, 0), "attestation level is hardware"));
  cases.push(("KeyMint level Software", leaf(lp.kd_fields[3] + 2, 0), "KeyMint level is hardware"));
  cases.push(("challenge byte", leaf(lp.kd_fields[4] + 5, 0xee), "pre/challenge hi/"));
  cases.push(("origin IMPORTED", leaf(lp.origin_value + 2, 2), "origin GENERATED"));
  cases.push(("userAuthType 0", leaf(lp.user_auth_value + 2, 0), "userAuthType nonzero"));
  cases.push(("deviceLocked FALSE", leaf(lp.rot_fields[1].unwrap() + 2, 0), "deviceLocked TRUE"));
  cases.push(("verifiedBootState Unverified", leaf(lp.rot_fields[2].unwrap() + 2, 2), "pre/Verified/"));
  cases.push(("purpose VERIFY only", leaf(lp.purpose_items[lp.purpose_sign].unwrap() + 2, 3), "SIGN = 2"));
  // authTimeout [505] (bf 83 79) → noAuthRequired [503] (bf 83 77).
  cases.push(("noAuthRequired in hw", leaf(lp.hw[lp.user_auth + 1].unwrap() + 2, 0x77), "hw noAuthRequired"));
  {
    let mut x = w.clone();
    let at = lp.sw[0].unwrap();
    x.tbs0[at + 1] = 0x83;
    x.tbs0[at + 2] = 0x77;
    cases.push(("noAuthRequired in sw", x, "sw noAuthRequired"));
  }
  cases.push(("package gms -> gmx", leaf(lp.pkg_fields[lp.gms][0] + 23, b'x'), "gms or gsf"));
  cases.push(("package gsf -> gsx", leaf(lp.pkg_fields[1 - lp.gms][0] + 23, b'x'), "gms or gsf"));
  cases.push(("signing digest byte", leaf(lp.digest + 9, 0), "Play Services signing digest"));
  cases.push(("extension OID byte", leaf(lp.oid + 11, 0x12), "attestation OID"));
  cases.push(("leaf SPKI curve OID byte", leaf(lp.tbs.top[6] + 20, 0x08), "key0/SPKI prefix"));
  cases.push(("window after notAfter", w.clone().with_window(20_261_121_000_000, 20_261_121_000_000), "window start ≤ notAfter"));
  cases.push(("window before notBefore", w.clone().with_window(20_261_105_000_000, 20_261_105_000_000), "notBefore ≤ window end"));
  {
    let mut x = w.clone();
    x.tbs1[cp.validity[1]] = 0x18;
    cases.push(("notAfter as GeneralizedTime", x, "notAfter/UTCTime"));
  }
  let plan = |f: &dyn Fn(&mut android_key::walk::LeafPlan)| {
    let mut x = w.clone();
    let mut p = lp.clone();
    f(&mut p);
    x.leaf_plan = Some(p);
    x
  };
  cases.push(("app id picked from another slot", plan(&|p| p.app = 0), "attestationApplicationId/picked tag"));
  cases.push(("extension list cut short", plan(&|p| p.ext_count -= 1), "extension list"));
  cases.push(("KeyDescription read at softwareEnforced", plan(&|p| p.kd = p.kd_fields[6]), "KeyDescription/only child"));
  // An extra active hardware item planted in the attestation challenge's bytes.
  cases.push((
    "extra hw slot at the challenge",
    plan(&|p| {
      p.hw[p.hw_count] = Some(p.kd_fields[4] + 2);
      p.hw_count += 1;
    }),
    "hardwareEnforced items",
  ));

  let mut failures = Vec::new();
  for (name, x, expect) in cases {
    match first_unsatisfied(x) {
      Some(rule) if rule.contains(expect) => {}
      other => failures.push(format!("{name}: expected a rule containing {expect:?}, got {other:?}")),
    }
  }
  assert!(failures.is_empty(), "{}", failures.join("\n"));
}
