//! Writes a proof and its public inputs for a vector, as a fixture for verifier tests elsewhere.
//!   cargo run --release -p android-key --example emit_bundle -- vector.json out.json
use std::sync::Arc;

use base64::Engine;
use android_key::api;
use android_key::core::Witness;

fn main() {
  let a: Vec<String> = std::env::args().collect();
  let v = android_key::vector::from_json(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
  let w = Arc::new(Witness::new(&v.attestation, v.key2).unwrap());
  let proof = api::prove(&api::setup().unwrap(), &w).unwrap();
  let b64 = |x: &[u8]| base64::engine::general_purpose::STANDARD.encode(x);
  let out = serde_json::json!({
    "bundle": b64(&bincode::serialize(&proof).unwrap()),
    "clientDataJSON": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&v.attestation.client_data_json),
    "certs": v.attestation.x5c[2..].iter().map(|c| b64(c)).collect::<Vec<_>>(),
    "cdh": hex::encode(w.cdh),
    "time": w.now,
    "timeEnd": w.now_end,
    "rpIdHash": hex::encode(w.rp_id_hash),
  });
  std::fs::write(&a[2], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
