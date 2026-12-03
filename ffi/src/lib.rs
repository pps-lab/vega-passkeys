//! UniFFI surface for native (iOS) proving. Same statement and proof format as the browser
//! prover, so the server verifies the result with `proofType: "zk-webauthn-v2"`.
//!
//! Swift usage:
//! ```swift
//! let prover = try VegaProver()               // transparent setup; slow, do it once in the background
//! let out = try prover.prove(inputs: inputs)  // ProofOutput { proof, publicValues, proveMs }
//! ```

use pop_vega::api::{self, EnrolledInputs, EntryInputs, LimitInputs, PopInputs, ProverKey};
use pop_vega::{circuit::TREE_DEPTH, poseidon};
use std::sync::Arc;
use std::time::Instant;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VegaError {
  /// The assertion, key or Merkle path is malformed or out of the circuit's bounds.
  #[error("invalid input: {msg}")]
  InvalidInput { msg: String },
  /// Setup or proving failed inside the proof system.
  #[error("prover error: {msg}")]
  Prover { msg: String },
}

impl From<api::PopError> for VegaError {
  fn from(e: api::PopError) -> Self {
    match e {
      api::PopError::Input(msg) => VegaError::InvalidInput { msg },
      other => VegaError::Prover { msg: other.to_string() },
    }
  }
}

/// Prover inputs. Byte fields are base64url (no padding); Merkle path elements are the hex
/// strings `/v1/pubkey` returns.
#[derive(uniffi::Record)]
pub struct ProverInputs {
  /// The signed authenticatorData (37..=128 bytes).
  pub authenticator_data: String,
  /// The signed clientData JSON (at most 375 bytes); must start with
  /// `{"type":"webauthn.get","challenge":"<challenge>"` (the WebAuthn client-data prefix).
  pub client_data_json: String,
  /// DER signature (as returned by `SecKeyCreateSignature`) or raw 64-byte r||s.
  pub signature: String,
  /// `x` from `/v1/pubkey`.
  pub pub_key_x: String,
  /// `y` from `/v1/pubkey`.
  pub pub_key_y: String,
  /// The 32-byte challenge from `/verify/start`, base64url.
  pub challenge: String,
  /// `merkle.pathElements` from `/v1/pubkey` (20 entries).
  pub path_elements: Vec<String>,
  /// `merkle.pathIndices` from `/v1/pubkey` (20 entries, 0 or 1).
  pub path_indices: Vec<u32>,
}

impl ProverInputs {
  fn into_pop(self) -> Result<PopInputs, VegaError> {
    Ok(PopInputs {
      authenticator_data: self.authenticator_data,
      client_data_json: self.client_data_json,
      signature: self.signature,
      pub_key_x: self.pub_key_x,
      pub_key_y: self.pub_key_y,
      challenge: self.challenge,
      path_elements: self.path_elements,
      path_indices: self
        .path_indices
        .into_iter()
        .map(|i| u8::try_from(i).map_err(|_| VegaError::InvalidInput { msg: "path index must be 0 or 1".into() }))
        .collect::<Result<_, _>>()?,
    })
  }
}

/// What a limited proof takes on top of `ProverInputs` (whose path is the one in the limit tree).
#[derive(uniffi::Record)]
pub struct LimitParams {
  /// The device's secret (`limit_secret`), hex.
  pub secret: String,
  /// The epoch's label as the server names it; its field element is derived here.
  pub epoch_label: String,
  /// Which of the epoch's uses this is, from 0.
  pub counter: u32,
  /// How many uses the server allows per epoch.
  pub limit: u32,
}

#[derive(uniffi::Record)]
pub struct ProofOutput {
  /// Proof bytes; send base64-encoded as `proof`.
  pub proof: Vec<u8>,
  /// `[challenge_hi, challenge_lo, merkle_root]` as hex; informational (the server recomputes them).
  pub public_values: Vec<String>,
  /// Wall-clock proving time, for `clientProofTimeMs`.
  pub prove_ms: u64,
}

/// Holds the prover key. Construct once (setup derives the key from the circuit; it takes on
/// the order of a second and a few hundred MB) and reuse for every proof. Thread-safe.
#[derive(uniffi::Object)]
pub struct VegaProver {
  pk: ProverKey,
  setup_ms: u64,
}

#[uniffi::export]
impl VegaProver {
  #[uniffi::constructor]
  pub fn new() -> Result<Arc<Self>, VegaError> {
    let t = Instant::now();
    let (pk, _vk) = api::setup()?;
    Ok(Arc::new(VegaProver { pk, setup_ms: t.elapsed().as_millis() as u64 }))
  }

  /// How long setup took, in milliseconds.
  pub fn setup_ms(&self) -> u64 {
    self.setup_ms
  }

  /// Proves a signed assertion. CPU-bound (uses all cores); call off the main thread.
  pub fn prove(&self, inputs: ProverInputs) -> Result<ProofOutput, VegaError> {
    let inputs = inputs.into_pop()?;
    let witness = inputs.witness()?;
    let t = Instant::now();
    let out = api::prove(&self.pk, witness)?;
    Ok(ProofOutput { proof: out.proof, public_values: out.public_values, prove_ms: t.elapsed().as_millis() as u64 })
  }
}

/// `VegaProver` for the limit circuit: its own key, so make one only for a session with a limit.
#[derive(uniffi::Object)]
pub struct VegaLimitProver {
  pk: ProverKey,
  setup_ms: u64,
}

#[uniffi::export]
impl VegaLimitProver {
  #[uniffi::constructor]
  pub fn new() -> Result<Arc<Self>, VegaError> {
    let t = Instant::now();
    let (pk, _vk) = api::setup_limit(TREE_DEPTH)?;
    Ok(Arc::new(VegaLimitProver { pk, setup_ms: t.elapsed().as_millis() as u64 }))
  }

  /// How long setup took, in milliseconds.
  pub fn setup_ms(&self) -> u64 {
    self.setup_ms
  }

  /// Proves a signed assertion and its use number. CPU-bound; call off the main thread. Public
  /// values: `[challenge_hi, challenge_lo, limit_root, epoch, limit, token]`.
  pub fn prove(&self, inputs: ProverInputs, limit: LimitParams) -> Result<ProofOutput, VegaError> {
    let inputs = LimitInputs {
      pop: inputs.into_pop()?,
      secret: limit.secret,
      epoch: api::scalar_to_hex(&api::epoch_from_label(&limit.epoch_label)),
      counter: limit.counter,
      limit: limit.limit,
    };
    let witness = inputs.witness()?;
    let t = Instant::now();
    let out = api::prove_limit(&self.pk, witness)?;
    Ok(ProofOutput { proof: out.proof, public_values: out.public_values, prove_ms: t.elapsed().as_millis() as u64 })
  }
}

/// `VegaProver` for the plain check over the limit tree (pop_vega::enrolled): an assertion with the key's path in
/// the limit tree, and the device's limit secret, which only makes the leaf. No token. Its own key.
#[derive(uniffi::Object)]
pub struct VegaEnrolledProver {
  pk: ProverKey,
  setup_ms: u64,
}

#[uniffi::export]
impl VegaEnrolledProver {
  #[uniffi::constructor]
  pub fn new() -> Result<Arc<Self>, VegaError> {
    let t = Instant::now();
    let (pk, _vk) = api::setup_enrolled(TREE_DEPTH)?;
    Ok(Arc::new(VegaEnrolledProver { pk, setup_ms: t.elapsed().as_millis() as u64 }))
  }

  /// How long setup took, in milliseconds.
  pub fn setup_ms(&self) -> u64 {
    self.setup_ms
  }

  /// Proves a signed assertion of a key enrolled in the limit tree. CPU-bound; call off the main thread.
  /// `secret` is the device's limit secret, hex. Public values: `[challenge_hi, challenge_lo, limit_root]`.
  pub fn prove(&self, inputs: ProverInputs, secret: String) -> Result<ProofOutput, VegaError> {
    let witness = EnrolledInputs { pop: inputs.into_pop()?, secret }.witness()?;
    let t = Instant::now();
    let out = api::prove_enrolled(&self.pk, witness)?;
    Ok(ProofOutput { proof: out.proof, public_values: out.public_values, prove_ms: t.elapsed().as_millis() as u64 })
  }
}

/// `VegaProver` for an event entry (pop_vega::entry): the entry's own signature (`verena.enter`), the key's
/// path in the credential tree, and N, the device's hash for the event, as a public output. Its own key.
#[derive(uniffi::Object)]
pub struct VegaEntryProver {
  pk: ProverKey,
  setup_ms: u64,
}

#[uniffi::export]
impl VegaEntryProver {
  #[uniffi::constructor]
  pub fn new() -> Result<Arc<Self>, VegaError> {
    let t = Instant::now();
    let (pk, _vk) = api::setup_entry(TREE_DEPTH)?;
    Ok(Arc::new(VegaEntryProver { pk, setup_ms: t.elapsed().as_millis() as u64 }))
  }

  /// How long setup took, in milliseconds.
  pub fn setup_ms(&self) -> u64 {
    self.setup_ms
  }

  /// Proves an entry. `inputs` carry the entry signature (clientData `{"type":"verena.enter",…}`) and the
  /// path in the credential tree; `event_tag` is E as `…/enter/appattest/start` gives it, base64url.
  /// CPU-bound; call off the main thread. Public values:
  /// `[challenge_hi, challenge_lo, merkle_root, event_hi, event_lo, n_hi, n_lo]`.
  pub fn prove(&self, inputs: ProverInputs, event_tag: String) -> Result<ProofOutput, VegaError> {
    let witness = EntryInputs { pop: inputs.into_pop()?, event_tag }.witness()?;
    let t = Instant::now();
    let out = api::prove_entry(&self.pk, witness)?;
    Ok(ProofOutput { proof: out.proof, public_values: out.public_values, prove_ms: t.elapsed().as_millis() as u64 })
  }
}

/// The root of the credential tree that this key's leaf reaches along a path, hex as PIR and `/v1/pubkey` give
/// roots. Equal to the root that came with the path only if the path is this key's: so a path fetched by a saved
/// leaf index (without PIR's first round) can be checked before it goes into a proof. `pub_key_x`/`y` base64url.
#[uniffi::export]
pub fn credential_root(pub_key_x: String, pub_key_y: String, path_elements: Vec<String>, path_indices: Vec<u32>) -> Result<String, VegaError> {
  let leaf = poseidon::commitment(coordinate(&pub_key_x)?, coordinate(&pub_key_y)?);
  root_along(leaf, path_elements, path_indices)
}

/// The root of the limit tree that this key's leaf, with the device's secret (hex), reaches along a path: as
/// `credential_root`, so that a limit-tree path fetched by a saved leaf index can be checked before it goes into a proof.
#[uniffi::export]
pub fn limit_root(pub_key_x: String, pub_key_y: String, secret: String, path_elements: Vec<String>, path_indices: Vec<u32>) -> Result<String, VegaError> {
  let key = poseidon::commitment(coordinate(&pub_key_x)?, coordinate(&pub_key_y)?);
  let leaf = poseidon::limit_leaf(key, poseidon::secret_commitment(api::scalar_from_hex(&secret)?));
  root_along(leaf, path_elements, path_indices)
}

/// A key coordinate, base64url, as a field element.
fn coordinate(s: &str) -> Result<pop_vega::Scalar, VegaError> {
  let be: [u8; 32] = api::b64url(s)?.try_into().map_err(|_| VegaError::InvalidInput { msg: "coordinate must be 32 bytes".into() })?;
  poseidon::scalar_from_be_bytes(&be).ok_or_else(|| VegaError::InvalidInput { msg: "coordinate not below modulus".into() })
}

/// The root a leaf reaches along a path, hex.
fn root_along(leaf: pop_vega::Scalar, path_elements: Vec<String>, path_indices: Vec<u32>) -> Result<String, VegaError> {
  if path_elements.len() != path_indices.len() {
    return Err(VegaError::InvalidInput { msg: "Merkle path and indices differ in length".into() });
  }
  let mut cur = leaf;
  for (sibling, index) in path_elements.iter().zip(path_indices) {
    let sibling = api::scalar_from_hex(sibling)?;
    cur = match index {
      0 => poseidon::node(cur, sibling),
      1 => poseidon::node(sibling, cur),
      _ => return Err(VegaError::InvalidInput { msg: "path index must be 0 or 1".into() }),
    };
  }
  Ok(api::scalar_to_hex(&cur))
}

/// A new limit secret from 32 random bytes, hex. Keep it on the device.
#[uniffi::export]
pub fn limit_secret(random: Vec<u8>) -> Result<String, VegaError> {
  Ok(api::scalar_to_hex(&api::secret_from_random(&random)?))
}

/// What the device enrolls for its secret, hex.
#[uniffi::export]
pub fn limit_secret_commitment(secret: String) -> Result<String, VegaError> {
  Ok(api::scalar_to_hex(&poseidon::secret_commitment(api::scalar_from_hex(&secret)?)))
}

/// The token of use `counter` in an epoch, hex: what a proof of it would publish. For asking whether
/// it is spent before the user is asked to sign.
#[uniffi::export]
pub fn limit_token(secret: String, epoch_label: String, counter: u32) -> Result<String, VegaError> {
  let secret = api::scalar_from_hex(&secret)?;
  Ok(api::scalar_to_hex(&poseidon::limit_token(secret, api::epoch_from_label(&epoch_label), counter)))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn proves_fixture() {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/vectors/fixture.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let i: PopInputs = serde_json::from_value(v["inputs"].clone()).unwrap();
    let inputs = || ProverInputs {
      authenticator_data: i.authenticator_data.clone(),
      client_data_json: i.client_data_json.clone(),
      signature: i.signature.clone(),
      pub_key_x: i.pub_key_x.clone(),
      pub_key_y: i.pub_key_y.clone(),
      challenge: i.challenge.clone(),
      path_elements: i.path_elements.clone(),
      path_indices: i.path_indices.iter().copied().map(u32::from).collect(),
    };
    let prover = VegaProver::new().unwrap();
    let out = prover.prove(inputs()).unwrap();
    let (_pk, vk) = api::setup().unwrap();
    assert_eq!(api::verify(&vk, &out.proof).unwrap(), out.public_values);

    let secret = limit_secret(vec![7; 32]).unwrap();
    assert!(limit_secret_commitment(secret.clone()).unwrap().starts_with("0x"));
    let limited = VegaLimitProver::new().unwrap();
    let params = |counter| LimitParams { secret: secret.clone(), epoch_label: "event/1".into(), counter, limit: 2 };
    let out = limited.prove(inputs(), params(1)).unwrap();
    let (_pk, vk) = api::setup_limit(TREE_DEPTH).unwrap();
    assert_eq!(api::verify(&vk, &out.proof).unwrap(), out.public_values);
    assert_eq!(limit_token(secret.clone(), "event/1".into(), 1).unwrap(), out.public_values[5]);
    assert!(limited.prove(inputs(), params(2)).is_err());
    let limit_root_of_proof = out.public_values[2].clone();

    // The plain check over the limit tree: the same leaf and root, and no token.
    let enrolled = VegaEnrolledProver::new().unwrap();
    let out = enrolled.prove(inputs(), secret.clone()).unwrap();
    let (_pk, vk) = api::setup_enrolled(TREE_DEPTH).unwrap();
    assert_eq!(api::verify(&vk, &out.proof).unwrap(), out.public_values);
    assert_eq!(out.public_values.len(), 3);
    assert_eq!(out.public_values[2], limit_root_of_proof);
    // The phone can check a limit-tree path before proving with it.
    let path = |i: &PopInputs| (i.path_elements.clone(), i.path_indices.iter().copied().map(u32::from).collect::<Vec<_>>());
    let (elements, indices) = path(&i);
    assert_eq!(limit_root(i.pub_key_x.clone(), i.pub_key_y.clone(), secret.clone(), elements.clone(), indices.clone()).unwrap(), limit_root_of_proof);
    let other = limit_secret(vec![8; 32]).unwrap();
    assert_ne!(limit_root(i.pub_key_x.clone(), i.pub_key_y.clone(), other, elements.clone(), indices.clone()).unwrap(), limit_root_of_proof);
    assert_ne!(credential_root(i.pub_key_x.clone(), i.pub_key_y.clone(), elements, indices).unwrap(), limit_root_of_proof);
  }
}
