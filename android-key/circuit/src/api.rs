//! Setup, prove and verify.

use std::sync::Arc;

use vega_prover::provider::{T256HyraxEngine, pt256::t256};
use vega_prover::vega_mc_zkp::{VegaMcProverKey, VegaMcVerifierKey, VegaMcZkSNARK};

use crate::core::{Core, Witness};
use crate::vendor::p256::PublicKey;
use crate::step::Step;

type E = T256HyraxEngine;
pub type Proof = VegaMcZkSNARK<E>;

/// Whether witness values fit machine words (Vega's `is_small`); the SHA bit values do.
const SMALL: bool = false;

pub struct Keys {
  pub pk: VegaMcProverKey<E>,
  pub vk: VegaMcVerifierKey<E>,
  pub instances: usize,
}

/// Deterministic, so prover and verifier derive the same keys.
pub fn setup() -> Result<Keys, String> {
  let core = Core::blank();
  let instances = core.layout.instances();
  let step = Step::blank(core.layout.clone(), 0);
  let (pk, vk) = VegaMcZkSNARK::<E>::setup(&step, &core, instances).map_err(|e| e.to_string())?;
  Ok(Keys { pk, vk, instances })
}

pub fn prove(keys: &Keys, w: &Arc<Witness>) -> Result<Proof, String> {
  let table = Arc::new(w.table()?);
  let steps = Step::all(&table);
  let core = Core {
    layout: table.layout.clone(),
    w: Some(w.clone()),
    table: Some(table),
  };
  let prep = VegaMcZkSNARK::prep_prove(&keys.pk, &steps, &core, SMALL).map_err(|e| e.to_string())?;
  let (proof, _) = VegaMcZkSNARK::prove(&keys.pk, &steps, &core, prep, SMALL).map_err(|e| e.to_string())?;
  Ok(proof)
}

/// Verifies a proof for public cdh = SHA-256(clientDataJSON), cert [2]'s key, SHA-256 of the RP ID
/// and the session window [start, end] (YYYYMMDDHHMMSS, UTC), which the verifier issues itself.
pub fn verify(keys: &Keys, proof: &Proof, cdh: &[u8; 32], key2: &PublicKey, rp_id_hash: &[u8; 32], start: u64, end: u64) -> Result<(), String> {
  let (steps, core) = proof.verify(&keys.vk, keys.instances).map_err(|e| e.to_string())?;
  for (i, s) in steps.iter().enumerate() {
    if s.as_slice() != [t256::Scalar::from(i as u64)] {
      return Err(format!("step instance {i} reports the wrong position"));
    }
  }
  if core != Core::public(cdh, key2, rp_id_hash, start, end) {
    return Err("core public values differ from the statement".into());
  }
  Ok(())
}
