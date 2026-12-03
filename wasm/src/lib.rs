//! wasm-bindgen surface for the browser prover (`--target web`) and the Node verifier
//! (`--target nodejs`). Setup is transparent and deterministic, so each side derives its
//! key from the circuit at init instead of downloading it.
//!
//! The circuit shape depends on the Merkle depth, so each side holds the key for one depth
//! at a time (a prover key is ~70 MB in memory) and re-derives it when the depth changes.

use pop_vega::api::{self, EnrolledInputs, EntryInputs, LimitInputs, PopInputs, ProverKey, VerifierKey};
use pop_vega::circuit::TREE_DEPTH;
use pop_vega::poseidon;
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

thread_local! {
  static PK: RefCell<Option<(usize, ProverKey)>> = const { RefCell::new(None) };
  static VK: RefCell<Option<(usize, VerifierKey)>> = const { RefCell::new(None) };
  // Split proof (benchmarks): the signature key is depth-independent.
  static SIG_PK: RefCell<Option<ProverKey>> = const { RefCell::new(None) };
  static ACC_PK: RefCell<Option<(usize, ProverKey)>> = const { RefCell::new(None) };
  // The limit circuit (limit.rs): derived only where it is used.
  static LIMIT_PK: RefCell<Option<(usize, ProverKey)>> = const { RefCell::new(None) };
  static LIMIT_VK: RefCell<Option<(usize, VerifierKey)>> = const { RefCell::new(None) };
  // The plain check over the limit tree (enrolled.rs).
  static ENROLLED_PK: RefCell<Option<(usize, ProverKey)>> = const { RefCell::new(None) };
  static ENROLLED_VK: RefCell<Option<(usize, VerifierKey)>> = const { RefCell::new(None) };
  static ENTRY_PK: RefCell<Option<(usize, ProverKey)>> = const { RefCell::new(None) };
  static ENTRY_VK: RefCell<Option<(usize, VerifierKey)>> = const { RefCell::new(None) };
}

fn err(e: impl std::fmt::Display) -> JsError {
  JsError::new(&e.to_string())
}

/// `initThreadPool(n)`: spawns the rayon pool. Call once after `init()`, before proving.
#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen(start)]
pub fn start() {
  console_error_panic_hook::set_once();
}

/// Derives the prover key for a Merkle depth (default 20). Idempotent per depth.
#[wasm_bindgen(js_name = initProver)]
pub fn init_prover(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if PK.with(|pk| matches!(&*pk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  // Drop the old key before deriving the new one, so both are never resident.
  PK.with(|cell| *cell.borrow_mut() = None);
  let (pk, _vk) = api::setup_with_depth(depth).map_err(err)?;
  PK.with(|cell| *cell.borrow_mut() = Some((depth, pk)));
  Ok(())
}

/// Derives the verifier key for a Merkle depth (default 20). Idempotent per depth.
#[wasm_bindgen(js_name = initVerifier)]
pub fn init_verifier(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if VK.with(|vk| matches!(&*vk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  VK.with(|cell| *cell.borrow_mut() = None);
  let (_pk, vk) = api::setup_with_depth(depth).map_err(err)?;
  VK.with(|cell| *cell.borrow_mut() = Some((depth, vk)));
  Ok(())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ProveResult {
  #[serde(with = "serde_bytes_compat")]
  proof: Vec<u8>,
  public_values: Vec<String>,
}

// Serialize the proof as a Uint8Array rather than a JS number array.
mod serde_bytes_compat {
  pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(v)
  }
}

/// Proves a WebAuthn assertion (see `PopInputs` for the shape); the depth is the Merkle
/// path's length. Returns `{ proof: Uint8Array, publicValues: string[] }`.
#[wasm_bindgen]
pub fn prove(inputs: JsValue) -> Result<JsValue, JsError> {
  let inputs: PopInputs = serde_wasm_bindgen::from_value(inputs).map_err(err)?;
  let witness = inputs.witness().map_err(err)?;
  init_prover(Some(witness.path.len()))?;
  let out = PK.with(|pk| api::prove(&pk.borrow().as_ref().expect("initialized").1, witness)).map_err(err)?;
  let result = ProveResult { proof: out.proof, public_values: out.public_values };
  serde_wasm_bindgen::to_value(&result).map_err(err)
}

/// Verifies a proof for a Merkle depth (default 20); returns its public values
/// `[challenge_hi, challenge_lo, root]` as hex, or throws.
#[wasm_bindgen]
pub fn verify(proof: &[u8], depth: Option<usize>) -> Result<Vec<String>, JsError> {
  init_verifier(depth)?;
  VK.with(|vk| api::verify(&vk.borrow().as_ref().expect("initialized").1, proof)).map_err(err)
}

/// Derives the prover key for the signature half of the split proof. Idempotent.
#[wasm_bindgen(js_name = initSignatureProver)]
pub fn init_signature_prover() -> Result<(), JsError> {
  if SIG_PK.with(|pk| pk.borrow().is_some()) {
    return Ok(());
  }
  let (pk, _vk) = api::setup_signature().map_err(err)?;
  SIG_PK.with(|cell| *cell.borrow_mut() = Some(pk));
  Ok(())
}

/// Derives the prover key for the accumulator half at a Merkle depth. Idempotent per depth.
#[wasm_bindgen(js_name = initAccumulatorProver)]
pub fn init_accumulator_prover(depth: usize) -> Result<(), JsError> {
  if ACC_PK.with(|pk| matches!(&*pk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  ACC_PK.with(|cell| *cell.borrow_mut() = None);
  let (pk, _vk) = api::setup_accumulator(depth).map_err(err)?;
  ACC_PK.with(|cell| *cell.borrow_mut() = Some((depth, pk)));
  Ok(())
}

fn split_inputs(inputs: JsValue, blind: &str) -> Result<(pop_vega::circuit::SigCircuit, pop_vega::circuit::AccCircuit), JsError> {
  let inputs: PopInputs = serde_wasm_bindgen::from_value(inputs).map_err(err)?;
  let witness = inputs.witness().map_err(err)?;
  Ok(api::split(witness, api::scalar_from_hex(blind).map_err(err)?))
}

/// Proves the signature half of the split proof; `blind` (hex field element) must be the
/// one the accumulator half uses. Returns `{ proof, publicValues: [hi, lo, link] }`.
#[wasm_bindgen(js_name = proveSignature)]
pub fn prove_signature(inputs: JsValue, blind: &str) -> Result<JsValue, JsError> {
  let (sig, _) = split_inputs(inputs, blind)?;
  init_signature_prover()?;
  let out = SIG_PK.with(|pk| api::prove_signature(pk.borrow().as_ref().expect("initialized"), sig)).map_err(err)?;
  serde_wasm_bindgen::to_value(&ProveResult { proof: out.proof, public_values: out.public_values }).map_err(err)
}

/// Proves the accumulator half for the path in `inputs`. Returns
/// `{ proof, publicValues: [link, root] }`.
#[wasm_bindgen(js_name = proveAccumulator)]
pub fn prove_accumulator(inputs: JsValue, blind: &str) -> Result<JsValue, JsError> {
  let (_, acc) = split_inputs(inputs, blind)?;
  init_accumulator_prover(acc.path.len())?;
  let out = ACC_PK.with(|pk| api::prove_accumulator(&pk.borrow().as_ref().expect("initialized").1, acc)).map_err(err)?;
  serde_wasm_bindgen::to_value(&ProveResult { proof: out.proof, public_values: out.public_values }).map_err(err)
}

/// Derives the limit circuit's prover key for a Merkle depth (default 20). Idempotent per depth.
#[wasm_bindgen(js_name = initLimitProver)]
pub fn init_limit_prover(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if LIMIT_PK.with(|pk| matches!(&*pk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  LIMIT_PK.with(|cell| *cell.borrow_mut() = None);
  let (pk, _vk) = api::setup_limit(depth).map_err(err)?;
  LIMIT_PK.with(|cell| *cell.borrow_mut() = Some((depth, pk)));
  Ok(())
}

/// Derives the limit circuit's verifier key for a Merkle depth (default 20). Idempotent per depth.
#[wasm_bindgen(js_name = initLimitVerifier)]
pub fn init_limit_verifier(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if LIMIT_VK.with(|vk| matches!(&*vk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  LIMIT_VK.with(|cell| *cell.borrow_mut() = None);
  let (_pk, vk) = api::setup_limit(depth).map_err(err)?;
  LIMIT_VK.with(|cell| *cell.borrow_mut() = Some((depth, vk)));
  Ok(())
}

/// Proves a limited assertion (see `LimitInputs` for the shape). Returns
/// `{ proof, publicValues: [hi, lo, limit_root, epoch, limit, token] }`.
#[wasm_bindgen(js_name = proveLimit)]
pub fn prove_limit(inputs: JsValue) -> Result<JsValue, JsError> {
  let inputs: LimitInputs = serde_wasm_bindgen::from_value(inputs).map_err(err)?;
  let witness = inputs.witness().map_err(err)?;
  init_limit_prover(Some(witness.pop.path.len()))?;
  let out = LIMIT_PK.with(|pk| api::prove_limit(&pk.borrow().as_ref().expect("initialized").1, witness)).map_err(err)?;
  serde_wasm_bindgen::to_value(&ProveResult { proof: out.proof, public_values: out.public_values }).map_err(err)
}

/// Verifies a limited proof for a Merkle depth (default 20); returns its public values, or throws.
#[wasm_bindgen(js_name = verifyLimit)]
pub fn verify_limit(proof: &[u8], depth: Option<usize>) -> Result<Vec<String>, JsError> {
  init_limit_verifier(depth)?;
  LIMIT_VK.with(|vk| api::verify(&vk.borrow().as_ref().expect("initialized").1, proof)).map_err(err)
}

/// All public values a limited proof must carry, except the token, which follows them.
#[wasm_bindgen(js_name = expectedLimitPublicValues)]
pub fn expected_limit_public_values(challenge: &str, root: &str, epoch: &str, limit: u32) -> Result<Vec<String>, JsError> {
  let challenge: [u8; 32] = api::b64url(challenge)
    .map_err(err)?
    .try_into()
    .map_err(|_| err("challenge must be 32 bytes"))?;
  let root = api::scalar_from_hex(root).map_err(err)?;
  let epoch = api::scalar_from_hex(epoch).map_err(err)?;
  api::expected_limit_public_values(&challenge, &root, &epoch, limit).map_err(err)
}

/// Derives the plain check's prover key over the limit tree (enrolled.rs) for a Merkle depth (default 20).
/// Idempotent per depth.
#[wasm_bindgen(js_name = initEnrolledProver)]
pub fn init_enrolled_prover(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if ENROLLED_PK.with(|pk| matches!(&*pk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  ENROLLED_PK.with(|cell| *cell.borrow_mut() = None);
  let (pk, _vk) = api::setup_enrolled(depth).map_err(err)?;
  ENROLLED_PK.with(|cell| *cell.borrow_mut() = Some((depth, pk)));
  Ok(())
}

/// Derives the plain check's verifier key over the limit tree for a Merkle depth (default 20). Idempotent per depth.
#[wasm_bindgen(js_name = initEnrolledVerifier)]
pub fn init_enrolled_verifier(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if ENROLLED_VK.with(|vk| matches!(&*vk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  ENROLLED_VK.with(|cell| *cell.borrow_mut() = None);
  let (_pk, vk) = api::setup_enrolled(depth).map_err(err)?;
  ENROLLED_VK.with(|cell| *cell.borrow_mut() = Some((depth, vk)));
  Ok(())
}

/// Proves the plain check over the limit tree (see `EnrolledInputs`: an assertion with the path in the limit
/// tree, and `secret`). Returns `{ proof, publicValues: [hi, lo, limit_root] }`; a verifier expects them as
/// `expectedPublicValues` gives them for the limit tree's root.
#[wasm_bindgen(js_name = proveEnrolled)]
pub fn prove_enrolled(inputs: JsValue) -> Result<JsValue, JsError> {
  let inputs: EnrolledInputs = serde_wasm_bindgen::from_value(inputs).map_err(err)?;
  let witness = inputs.witness().map_err(err)?;
  init_enrolled_prover(Some(witness.pop.path.len()))?;
  let out = ENROLLED_PK.with(|pk| api::prove_enrolled(&pk.borrow().as_ref().expect("initialized").1, witness)).map_err(err)?;
  serde_wasm_bindgen::to_value(&ProveResult { proof: out.proof, public_values: out.public_values }).map_err(err)
}

/// Verifies a proof of the plain check over the limit tree for a Merkle depth (default 20); returns its public
/// values, or throws.
#[wasm_bindgen(js_name = verifyEnrolled)]
pub fn verify_enrolled(proof: &[u8], depth: Option<usize>) -> Result<Vec<String>, JsError> {
  init_enrolled_verifier(depth)?;
  ENROLLED_VK.with(|vk| api::verify(&vk.borrow().as_ref().expect("initialized").1, proof)).map_err(err)
}

/// Derives the entry circuit's prover key for a Merkle depth (default 20). Idempotent per depth. The iOS app
/// proves natively (ffi); this is for tests and benchmarks.
#[wasm_bindgen(js_name = initEntryProver)]
pub fn init_entry_prover(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if ENTRY_PK.with(|pk| matches!(&*pk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  ENTRY_PK.with(|cell| *cell.borrow_mut() = None);
  let (pk, _vk) = api::setup_entry(depth).map_err(err)?;
  ENTRY_PK.with(|cell| *cell.borrow_mut() = Some((depth, pk)));
  Ok(())
}

/// Proves an entry (see `EntryInputs`). Returns `{ proof, publicValues }`.
#[wasm_bindgen(js_name = proveEntry)]
pub fn prove_entry(inputs: JsValue) -> Result<JsValue, JsError> {
  let inputs: EntryInputs = serde_wasm_bindgen::from_value(inputs).map_err(err)?;
  let witness = inputs.witness().map_err(err)?;
  init_entry_prover(Some(witness.pop.path.len()))?;
  let out = ENTRY_PK.with(|pk| api::prove_entry(&pk.borrow().as_ref().expect("initialized").1, witness)).map_err(err)?;
  serde_wasm_bindgen::to_value(&ProveResult { proof: out.proof, public_values: out.public_values }).map_err(err)
}

/// Derives the entry circuit's verifier key (pop_vega::entry) for a Merkle depth (default 20). Idempotent per depth.
#[wasm_bindgen(js_name = initEntryVerifier)]
pub fn init_entry_verifier(depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  if ENTRY_VK.with(|vk| matches!(&*vk.borrow(), Some((d, _)) if *d == depth)) {
    return Ok(());
  }
  ENTRY_VK.with(|cell| *cell.borrow_mut() = None);
  let (_pk, vk) = api::setup_entry(depth).map_err(err)?;
  ENTRY_VK.with(|cell| *cell.borrow_mut() = Some((depth, vk)));
  Ok(())
}

// --- Pre-derived verifier keys ---
// Setup is deterministic, so a server can derive each verifier key ahead of time (export*), ship the
// bytes and load them at startup (load*) instead of deriving them there. The caller vouches that the
// bytes are this circuit's key at this depth: a wrong key rejects every proof.

type VkCell = RefCell<Option<(usize, VerifierKey)>>;

fn export_vk(cell: &'static std::thread::LocalKey<VkCell>) -> Result<Vec<u8>, JsError> {
  cell.with(|vk| api::serialize(&vk.borrow().as_ref().expect("initialized").1)).map_err(err)
}

fn load_vk(cell: &'static std::thread::LocalKey<VkCell>, bytes: &[u8], depth: Option<usize>) -> Result<(), JsError> {
  let depth = depth.unwrap_or(TREE_DEPTH);
  cell.with(|c| *c.borrow_mut() = None);
  let vk: VerifierKey = api::deserialize(bytes).map_err(err)?;
  cell.with(|c| *c.borrow_mut() = Some((depth, vk)));
  Ok(())
}

/// The verifier key for a Merkle depth (default 20), bincode-serialized.
#[wasm_bindgen(js_name = exportVerifierKey)]
pub fn export_verifier_key(depth: Option<usize>) -> Result<Vec<u8>, JsError> {
  init_verifier(depth)?;
  export_vk(&VK)
}

/// Loads `exportVerifierKey`'s bytes as the verifier key for a Merkle depth (default 20).
#[wasm_bindgen(js_name = loadVerifierKey)]
pub fn load_verifier_key(bytes: &[u8], depth: Option<usize>) -> Result<(), JsError> {
  load_vk(&VK, bytes, depth)
}

/// The limit circuit's verifier key; see `exportVerifierKey`.
#[wasm_bindgen(js_name = exportLimitVerifierKey)]
pub fn export_limit_verifier_key(depth: Option<usize>) -> Result<Vec<u8>, JsError> {
  init_limit_verifier(depth)?;
  export_vk(&LIMIT_VK)
}

/// Loads the limit circuit's verifier key; see `loadVerifierKey`.
#[wasm_bindgen(js_name = loadLimitVerifierKey)]
pub fn load_limit_verifier_key(bytes: &[u8], depth: Option<usize>) -> Result<(), JsError> {
  load_vk(&LIMIT_VK, bytes, depth)
}

/// The plain check's verifier key over the limit tree; see `exportVerifierKey`.
#[wasm_bindgen(js_name = exportEnrolledVerifierKey)]
pub fn export_enrolled_verifier_key(depth: Option<usize>) -> Result<Vec<u8>, JsError> {
  init_enrolled_verifier(depth)?;
  export_vk(&ENROLLED_VK)
}

/// Loads the plain check's verifier key over the limit tree; see `loadVerifierKey`.
#[wasm_bindgen(js_name = loadEnrolledVerifierKey)]
pub fn load_enrolled_verifier_key(bytes: &[u8], depth: Option<usize>) -> Result<(), JsError> {
  load_vk(&ENROLLED_VK, bytes, depth)
}

/// The entry circuit's verifier key; see `exportVerifierKey`.
#[wasm_bindgen(js_name = exportEntryVerifierKey)]
pub fn export_entry_verifier_key(depth: Option<usize>) -> Result<Vec<u8>, JsError> {
  init_entry_verifier(depth)?;
  export_vk(&ENTRY_VK)
}

/// Loads the entry circuit's verifier key; see `loadVerifierKey`.
#[wasm_bindgen(js_name = loadEntryVerifierKey)]
pub fn load_entry_verifier_key(bytes: &[u8], depth: Option<usize>) -> Result<(), JsError> {
  load_vk(&ENTRY_VK, bytes, depth)
}

/// Verifies an entry proof for a Merkle depth (default 20); returns its public values, or throws.
#[wasm_bindgen(js_name = verifyEntry)]
pub fn verify_entry(proof: &[u8], depth: Option<usize>) -> Result<Vec<String>, JsError> {
  init_entry_verifier(depth)?;
  ENTRY_VK.with(|vk| api::verify(&vk.borrow().as_ref().expect("initialized").1, proof)).map_err(err)
}

/// All public values an entry proof must carry, except N's two halves, which follow them. `event_tag` is
/// E, 32 bytes base64url.
#[wasm_bindgen(js_name = expectedEntryPublicValues)]
pub fn expected_entry_public_values(challenge: &str, root: &str, event_tag: &str) -> Result<Vec<String>, JsError> {
  let bytes32 = |s: &str, what: &str| -> Result<[u8; 32], JsError> {
    api::b64url(s).map_err(err)?.try_into().map_err(|_| err(format!("{what} must be 32 bytes")))
  };
  let root = api::scalar_from_hex(root).map_err(err)?;
  Ok(api::expected_entry_public_values(&bytes32(challenge, "challenge")?, &root, &bytes32(event_tag, "event tag")?))
}

/// N, hex, from an entry proof's public values.
#[wasm_bindgen(js_name = entryNullifier)]
pub fn entry_nullifier(public_values: Vec<String>) -> Result<String, JsError> {
  api::entry_nullifier(&public_values).map(|n| n.iter().map(|b| format!("{b:02x}")).collect()).map_err(err)
}

/// The field element (hex) that stands for an epoch label.
#[wasm_bindgen(js_name = epochFromLabel)]
pub fn epoch_from_label(label: &str) -> String {
  api::scalar_to_hex(&api::epoch_from_label(label))
}

/// A device's limit secret (hex) from 32 random bytes.
#[wasm_bindgen(js_name = secretFromRandom)]
pub fn secret_from_random(bytes: &[u8]) -> Result<String, JsError> {
  Ok(api::scalar_to_hex(&api::secret_from_random(bytes).map_err(err)?))
}

/// What a device enrolls: the commitment to its secret (hex).
#[wasm_bindgen(js_name = secretCommitment)]
pub fn secret_commitment(secret: &str) -> Result<String, JsError> {
  Ok(api::scalar_to_hex(&poseidon::secret_commitment(api::scalar_from_hex(secret).map_err(err)?)))
}

/// The token (hex) of use `counter` in the epoch a label names: what a proof of it publishes.
#[wasm_bindgen(js_name = limitToken)]
pub fn limit_token(secret: &str, label: &str, counter: u32) -> Result<String, JsError> {
  let secret = api::scalar_from_hex(secret).map_err(err)?;
  Ok(api::scalar_to_hex(&poseidon::limit_token(secret, api::epoch_from_label(label), counter)))
}

/// A limit tree leaf over a key's commitment and its secret's commitment (hex).
#[wasm_bindgen(js_name = limitLeaf)]
pub fn limit_leaf(key_commitment: &str, secret_commitment: &str) -> Result<String, JsError> {
  let key = api::scalar_from_hex(key_commitment).map_err(err)?;
  let secret = api::scalar_from_hex(secret_commitment).map_err(err)?;
  Ok(api::scalar_to_hex(&poseidon::limit_leaf(key, secret)))
}

/// Public values a valid proof for this challenge (base64url) and root (hex) carries.
#[wasm_bindgen(js_name = expectedPublicValues)]
pub fn expected_public_values(challenge: &str, root: &str) -> Result<Vec<String>, JsError> {
  let challenge: [u8; 32] = api::b64url(challenge)
    .map_err(err)?
    .try_into()
    .map_err(|_| err("challenge must be 32 bytes"))?;
  Ok(api::expected_public_values(&challenge, &api::scalar_from_hex(root).map_err(err)?))
}

/// Poseidon commitment to a P-256 public key given as raw 32-byte coordinates.
#[wasm_bindgen]
pub fn commitment(x: &[u8], y: &[u8]) -> Result<String, JsError> {
  let coord = |b: &[u8]| -> Result<_, JsError> {
    let be: [u8; 32] = b.try_into().map_err(|_| err("coordinate must be 32 bytes"))?;
    poseidon::scalar_from_be_bytes(&be).ok_or_else(|| err("coordinate not below modulus"))
  };
  Ok(api::scalar_to_hex(&poseidon::commitment(coord(x)?, coord(y)?)))
}

/// Poseidon Merkle node over two hex field elements.
#[wasm_bindgen(js_name = merkleNode)]
pub fn merkle_node(left: &str, right: &str) -> Result<String, JsError> {
  let l = api::scalar_from_hex(left).map_err(err)?;
  let r = api::scalar_from_hex(right).map_err(err)?;
  Ok(api::scalar_to_hex(&poseidon::node(l, r)))
}
