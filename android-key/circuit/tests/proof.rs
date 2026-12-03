//! The Pixel 7 proof verifies; wrong public values are rejected; witnesses that point the walk
//! elsewhere, or attestations that fail a check, give no verifying proof.

use std::sync::Arc;

use android_key::api;
use android_key::core::Witness;
use android_key::vendor::p256::PublicKey;

fn load(name: &str) -> android_key::vector::Vector {
  let p = format!("{}/../testdata/{name}", env!("CARGO_MANIFEST_DIR"));
  android_key::vector::from_json(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// Proves for a witness and verifies against the given public values; Err if either fails.
fn prove_verify(keys: &api::Keys, w: &Arc<Witness>, cdh: &[u8; 32], key2: &PublicKey, rp: &[u8; 32], time: u64) -> Result<(), String> {
  let end = if time == w.now { w.now_end } else { time };
  let proof = api::prove(keys, w)?;
  api::verify(keys, &proof, cdh, key2, rp, time, end)
}

#[test]
fn proof() {
  let keys = api::setup().unwrap();
  let v = load("output-vector.json");
  let key2 = PublicKey { x: v.key2.0, y: v.key2.1 };
  let w = Witness::new(&v.attestation, v.key2).unwrap();
  let (cdh, rp, time) = (w.cdh, w.rp_id_hash, w.now);
  let honest = Arc::new(w.clone());
  prove_verify(&keys, &honest, &cdh, &key2, &rp, time).expect("the Pixel 7 attestation proves");

  // Wrong public values.
  let flip = |mut b: [u8; 32]| {
    b[31] ^= 1;
    b
  };
  assert!(prove_verify(&keys, &honest, &flip(cdh), &key2, &rp, time).is_err(), "other cdh");
  assert!(prove_verify(&keys, &honest, &cdh, &key2, &flip(rp), time).is_err(), "other RP ID");
  assert!(prove_verify(&keys, &honest, &cdh, &key2, &rp, time + 100).is_err(), "other time");

  // A time outside cert [1]'s validity cannot be proved.
  let late = Arc::new(w.clone().with_now(20_991_231_000_000));
  assert!(prove_verify(&keys, &late, &cdh, &key2, &rp, late.now).is_err(), "cert [1] expired");

  // Pointing the walk elsewhere: every mutation must break the proof.
  let lp = w.leaf_plan.clone().unwrap();
  let mutations: Vec<(&str, Box<dyn Fn(&mut android_key::walk::LeafPlan)>)> = vec![
    ("origin value shifted", Box::new(|p| p.origin_value += 1)),
    ("challenge field shifted", Box::new(|p| p.kd_fields[4] += 2)),
    ("hardware list cut short", Box::new(|p| p.hw_count -= 1)),
    ("SPKI read elsewhere", Box::new(|p| p.tbs.top[6] += 1)),
    ("rootOfTrust picked from another item", Box::new(|p| p.rot = p.origin)),
  ];
  for (name, m) in mutations {
    let mut w2 = w.clone();
    let mut p = lp.clone();
    m(&mut p);
    w2.leaf_plan = Some(p);
    assert!(prove_verify(&keys, &Arc::new(w2), &cdh, &key2, &rp, time).is_err(), "{name}");
  }

  // The synthetic vector is well formed but signed by test keys and attested by an app that is
  // not Play Services (its signing digest differs): no proof.
  let s = load("synthetic.json");
  let ws = Witness::new(&s.attestation, s.key2).unwrap();
  let k2 = PublicKey { x: s.key2.0, y: s.key2.1 };
  assert!(prove_verify(&keys, &Arc::new(ws.clone()), &ws.cdh, &k2, &ws.rp_id_hash, ws.now).is_err(), "attesting app");

  // The planted-challenge vector: a fake KeyDescription that passes the checks is planted in the
  // 128-byte challenge, and the real one fails them. The walk reaches the real fields, so there is
  // no witness that proves.
  let pv = load("planted-challenge.json");
  let wp = Witness::new(&pv.attestation, pv.key2).unwrap();
  let k2 = PublicKey { x: pv.key2.0, y: pv.key2.1 };
  assert!(wp.leaf_plan.is_none(), "the honest walk finds no userAuthType / attesting app");
  // Reuse the Pixel's walk shape against these bytes: still no proof.
  let mut wp2 = wp.clone();
  wp2.leaf_plan = Some(lp.clone());
  assert!(prove_verify(&keys, &Arc::new(wp2), &wp.cdh, &k2, &wp.rp_id_hash, wp.now).is_err(), "planted challenge");
}
