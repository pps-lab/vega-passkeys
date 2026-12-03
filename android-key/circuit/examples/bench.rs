//! Native benchmark: setup, then `runs` proofs (after one warm-up) and verifications of a vector.
//!   RAYON_NUM_THREADS=4 cargo run --release -p android-key --example bench -- testdata/output-vector.json 10
use std::sync::Arc;
use std::time::Instant;

use android_key::api;
use android_key::core::Witness;
use android_key::vendor::p256::PublicKey;

fn ms(t: Instant) -> f64 {
  t.elapsed().as_secs_f64() * 1000.0
}

fn p50(mut v: Vec<f64>) -> f64 {
  v.sort_by(|a, b| a.partial_cmp(b).unwrap());
  v[v.len() / 2]
}

fn main() {
  let a: Vec<String> = std::env::args().collect();
  let v = android_key::vector::from_json(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
  let runs: usize = a.get(2).map_or(10, |r| r.parse().unwrap());
  let w = Arc::new(Witness::new(&v.attestation, v.key2).unwrap());
  let key2 = PublicKey { x: v.key2.0, y: v.key2.1 };

  let t = Instant::now();
  let keys = api::setup().unwrap();
  let setup = ms(t);
  let mut prove = vec![];
  let mut verify = vec![];
  let mut size = 0;
  for i in 0..=runs {
    let t = Instant::now();
    let proof = api::prove(&keys, &w).unwrap();
    let p = ms(t);
    let t = Instant::now();
    api::verify(&keys, &proof, &w.cdh, &key2, &w.rp_id_hash, w.now, w.now_end).unwrap();
    if i > 0 {
      prove.push(p);
      verify.push(ms(t));
    }
    size = bincode::serialize(&proof).unwrap().len();
  }
  println!(
    "threads {}  setup {setup:.0} ms  prove p50 {:.0} ms  verify p50 {:.0} ms  proof {size} bytes",
    rayon::current_num_threads(),
    p50(prove),
    p50(verify)
  );
}
