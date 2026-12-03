//! wasm bindings: the browser prover and the Node verifier.

use std::sync::Arc;

use base64::Engine;
use wasm_bindgen::prelude::*;

use android_key::api;
use android_key::core::Witness;
use android_key::vector;

#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen(start)]
pub fn start() {
  console_error_panic_hook::set_once();
}

#[wasm_bindgen]
pub fn num_threads() -> usize {
  rayon::current_num_threads()
}

fn err(e: impl std::fmt::Display) -> JsError {
  JsError::new(&e.to_string())
}

#[wasm_bindgen]
pub struct LiveProver {
  keys: api::Keys,
}

#[wasm_bindgen]
impl LiveProver {
  /// Runs setup (deterministic, so prover and verifier derive the same keys).
  #[wasm_bindgen(constructor)]
  pub fn new() -> Result<LiveProver, JsError> {
    Ok(LiveProver { keys: api::setup().map_err(err)? })
  }

  /// Proves from a WebAuthn registration response: the raw attestationObject and clientDataJSON.
  /// cert [2]'s key is read from x5c[2]. `time` and `time_end` are the session window the server
  /// issued with the challenge (YYYYMMDDHHMMSS UTC, rounded to the minute, so the proof does not
  /// reveal the phone's clock); 0 uses this device's clock. Returns JSON {bundle (base64),
  /// proof_bytes, public_certs, time}. Only the proof is meant to leave the device; the caller sends
  /// clientDataJSON (public) and x5c[2..] (Google's certificates) next to it.
  pub fn prove(&self, attestation_object: &[u8], client_data_json: &[u8], time: f64, time_end: f64) -> Result<String, JsError> {
    // Name the reason a genuine attestation cannot be proved, for the page's message. Checked before
    // anything else is parsed, since a factory chain's certificates may not be P-256.
    let att = android_key::attestation::Attestation::parse(attestation_object, client_data_json).map_err(err)?;
    if !att.x5c.get(2).is_some_and(|c| android_key::attestation::find(c, b"Droid CA3").is_some()) {
      return Err(JsError::new("not_rkp: the attestation chain uses a factory key, not a remotely provisioned one"));
    }
    let v = vector::from_parts(attestation_object, client_data_json, None).map_err(err)?;
    let time = if time > 0.0 {
      time as u64
    } else {
      let unix = web_time::SystemTime::now().duration_since(web_time::SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
      android_key::walk::time_number(unix / 60 * 60)
    };
    let end = if time_end > 0.0 { time_end as u64 } else { time };
    let w = Witness::new(&v.attestation, v.key2).map_err(|e| JsError::new(&format!("shape: {e}")))?.with_window(time, end);
    if let Some(e) = &w.leaf_plan_err {
      return Err(JsError::new(&format!("shape: {e}")));
    }
    if w.cert1_plan.is_none() {
      return Err(JsError::new("shape: the device certificate's layout is not supported"));
    }
    let proof = api::prove(&self.keys, &Arc::new(w)).map_err(err)?;
    let bytes = bincode::serialize(&proof).map_err(err)?;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    Ok(
      serde_json::json!({
        "bundle": b64(&bytes),
        "proof_bytes": bytes.len(),
        "public_certs": v.attestation.x5c[2..].iter().map(|c| b64(c)).collect::<Vec<_>>(),
        "time": time,
      })
      .to_string(),
    )
  }
}

/// Server-side verifier (built for Node with `--target nodejs`).
#[wasm_bindgen]
pub struct Verifier {
  keys: api::Keys,
}

#[wasm_bindgen]
impl Verifier {
  #[wasm_bindgen(constructor)]
  pub fn new() -> Result<Verifier, JsError> {
    Ok(Verifier { keys: api::setup().map_err(err)? })
  }

  /// Verifies a proof for public cdh = SHA-256(clientDataJSON), cert [2]'s P-256 key (x, y),
  /// SHA-256 of the RP ID (32 bytes each) and the session window [time, time_end]
  /// (YYYYMMDDHHMMSS UTC, issued by the caller). Throws on rejection.
  pub fn verify(&self, proof: &[u8], cdh: &[u8], key2_x: &[u8], key2_y: &[u8], rp_id_hash: &[u8], time: f64, time_end: f64) -> Result<(), JsError> {
    let arr = |b: &[u8], what: &str| -> Result<[u8; 32], JsError> { b.try_into().map_err(|_| JsError::new(&format!("{what} must be 32 bytes"))) };
    if proof.len() > 1 << 20 {
      return Err(JsError::new("proof too large"));
    }
    // bincode::deserialize ignores trailing bytes. That keeps proofs from older provers (followed by
    // two empty fields) verifying during a rollout; appended bytes don't change what is proved.
    let p: api::Proof = bincode::deserialize(proof).map_err(|e| JsError::new(&format!("malformed proof: {e}")))?;
    let key2 = android_key::vendor::p256::PublicKey { x: arr(key2_x, "key2 x")?, y: arr(key2_y, "key2 y")? };
    api::verify(&self.keys, &p, &arr(cdh, "cdh")?, &key2, &arr(rp_id_hash, "rpIdHash")?, time as u64, time_end as u64).map_err(|e| JsError::new(&e))
  }
}
