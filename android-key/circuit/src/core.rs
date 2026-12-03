//! The core circuit and the prover's witness.
//!
//! Public: cdh = SHA-256(clientDataJSON), the P-256 key of cert [2] (key2), SHA-256 of the RP ID,
//! and the session's time window. Private: cert [1], cert [0], attStmt.sig, authData. What the
//! precommitted segment proves is in `statement.rs`; the rest segment compares its facts with the
//! public values.

use std::sync::Arc;

use bellpepper_core::{ConstraintSystem, SynthesisError, boolean::Boolean, num::AllocatedNum};
use vega_prover::provider::{T256HyraxEngine, pt256::t256};
use vega_prover::traits::circuit::VegaCircuit;

use crate::vendor::bits::{digest_bits, pack_bytes};
use crate::vendor::lc::{Lc, equal, from_be};
use crate::vendor::p256::{PublicKey, Signature};
use crate::vendor::window::Message;
use crate::table::{self, Cells, Layout, Region, Table};

/// Region capacities in blocks: authData ‖ cdh, TBS0 (leaf), TBS1 (cert [1]).
pub const AUTH_BLOCKS: usize = 4;
pub const TBS0_BLOCKS: usize = 12;
pub const TBS1_BLOCKS: usize = 10;

/// SHA-256 compressions per step instance. The core is larger than one compression, and Vega pads
/// step and core to the same size, so each step does two.
pub const PER_INSTANCE: usize = 2;

/// Number of public values of the core.
pub const PUBLIC_LEN: usize = 8;

pub fn layout() -> Layout {
  Layout::pack(&[AUTH_BLOCKS, TBS0_BLOCKS, TBS1_BLOCKS], PER_INSTANCE)
}

/// Everything the prover knows, with the DER walks planned natively.
#[derive(Clone, Debug)]
pub struct Witness {
  pub auth_msg: Vec<u8>,
  pub cdh: [u8; 32],
  pub tbs0: Vec<u8>,
  pub tbs1: Vec<u8>,
  pub sig_att: Signature,
  pub sig0: Signature,
  pub sig1: Signature,
  pub key2: PublicKey,
  pub leaf_plan: Option<crate::walk::LeafPlan>,
  /// Why the leaf walk could not be planned (unsupported shape), if it could not.
  pub leaf_plan_err: Option<String>,
  pub cert1_plan: Option<crate::walk::TbsPlan>,
  pub rp_id_hash: [u8; 32],
  /// The session's time window [now, now_end] (YYYYMMDDHHMMSS, UTC), which must overlap cert [1]'s
  /// validity: notBefore ≤ now_end and now ≤ notAfter.
  pub now: u64,
  pub now_end: u64,
}

impl Witness {
  pub fn new(att: &crate::attestation::Attestation, key2: ([u8; 32], [u8; 32])) -> Result<Self, String> {
    use crate::attestation::Cert;
    let c0 = Cert::parse(&att.x5c[0])?;
    let c1 = Cert::parse(&att.x5c[1])?;
    c0.key.ok_or("cert [0] key is not P-256")?;
    c1.key.ok_or("cert [1] key is not P-256")?;
    let sig = |s: ([u8; 32], [u8; 32])| Signature::from_rs(&s.0, &s.1);
    let (leaf_plan, leaf_plan_err) = match crate::walk::leaf_plan(&c0.tbs) {
      Ok(p) => (Some(p), None),
      Err(e) => (None, Some(e)),
    };
    let cert1_plan = crate::walk::tbs_plan(&c1.tbs).ok().map(|p| p.0);
    let now = cert1_plan.as_ref().map(|p| default_now(&c1.tbs, p)).unwrap_or(0);
    Ok(Witness {
      auth_msg: att.signed_message(),
      cdh: att.client_data_hash(),
      sig_att: sig(att.sig),
      sig0: sig(c0.sig),
      sig1: sig(c1.sig),
      key2: PublicKey { x: key2.0, y: key2.1 },
      leaf_plan,
      leaf_plan_err,
      cert1_plan,
      rp_id_hash: att.auth_data.get(..32).and_then(|b| b.try_into().ok()).ok_or("authData too short")?,
      now,
      now_end: now,
      tbs0: c0.tbs,
      tbs1: c1.tbs,
    })
  }

  /// Sets the time the proof is made for (YYYYMMDDHHMMSS, UTC): a window of one instant.
  pub fn with_now(self, now: u64) -> Self {
    self.with_window(now, now)
  }

  /// Sets the session's time window [start, end] (YYYYMMDDHHMMSS, UTC).
  pub fn with_window(mut self, start: u64, end: u64) -> Self {
    self.now = start;
    self.now_end = end;
    self
  }

  pub fn auth_data_len(&self) -> usize {
    self.auth_msg.len() - 32
  }

  pub fn table(&self) -> Result<Table, String> {
    Table::new(layout(), &[&self.auth_msg, &self.tbs0, &self.tbs1])
  }
}

/// A time inside cert [1]'s validity, for tests on stored vectors: notBefore + 1 day
/// (YYYYMMDD + 1, valid for days 1–27).
fn default_now(tbs1: &[u8], plan: &crate::walk::TbsPlan) -> u64 {
  let t = |at: usize| crate::attestation::der::read(tbs1, at).ok().and_then(|t| (t.end - t.value_start == 13).then(|| crate::walk::utc_number(&tbs1[t.value_start..t.end - 1])));
  match (t(plan.validity[0]), t(plan.validity[1])) {
    (Some(a), Some(_)) => a + 1_000_000,
    _ => 0,
  }
}

/// Opens authData ‖ cdh, checks cdh is its last 32 bytes, and returns (message digest bits, cdh as
/// two 128-bit halves).
pub(crate) fn auth_part<CS: ConstraintSystem<t256::Scalar>>(
  mut cs: CS,
  cells: &Cells,
  region: Region,
  w: Option<&Witness>,
) -> Result<(Vec<Boolean>, [Lc; 2]), SynthesisError> {
  let last = w.map(|w| table::last_block(w.auth_msg.len()));
  let (m, digest) = Message::open(cs.namespace(|| "auth msg"), cells, region, last)?;
  let cdh_at = w.map(|w| w.auth_data_len());
  let cdh = m.read(cs.namespace(|| "cdh"), cdh_at, 32)?;
  // The length field of the last block says the message ends right after cdh.
  let len_at = last.map(|l| 64 * l + 56);
  let len = m.read(cs.namespace(|| "length field"), len_at, 8)?;
  let expected_at = m.last_index().scale(t256::Scalar::from(64)) + &Lc::small(56);
  equal(cs.namespace(|| "length field at end of last block"), &len.offset, &expected_at);
  let bit_len = (cdh.offset.clone() + &Lc::small(32)).scale(t256::Scalar::from(8));
  equal(cs.namespace(|| "message ends after cdh"), &pack_bytes(&len.bytes), &bit_len);
  let digest = digest_bits(cs.namespace(|| "auth digest bits"), &digest)?;
  Ok((digest, [pack_bytes(&cdh.bytes[..16]), pack_bytes(&cdh.bytes[16..])]))
}

#[derive(Clone, Debug)]
pub struct Core {
  pub layout: Layout,
  pub w: Option<Arc<Witness>>,
  pub table: Option<Arc<Table>>,
}

impl Core {
  pub fn blank() -> Self {
    Core { layout: layout(), w: None, table: None }
  }

  /// The public values: cdh (2 halves), key2 (x, y), rpIdHash (2 halves), window start and end.
  pub fn public(cdh: &[u8; 32], key2: &PublicKey, rp_id_hash: &[u8; 32], start: u64, end: u64) -> Vec<t256::Scalar> {
    vec![
      from_be(&cdh[..16]),
      from_be(&cdh[16..]),
      from_be(&key2.x),
      from_be(&key2.y),
      from_be(&rp_id_hash[..16]),
      from_be(&rp_id_hash[16..]),
      t256::Scalar::from(start),
      t256::Scalar::from(end),
    ]
  }
}

impl VegaCircuit<T256HyraxEngine> for Core {
  fn public_values(&self) -> Result<Vec<t256::Scalar>, SynthesisError> {
    let w = self.w.as_deref().ok_or(SynthesisError::AssignmentMissing)?;
    Ok(Self::public(&w.cdh, &w.key2, &w.rp_id_hash, w.now, w.now_end))
  }

  fn shared<CS: ConstraintSystem<t256::Scalar>>(&self, cs: &mut CS) -> Result<Vec<AllocatedNum<t256::Scalar>>, SynthesisError> {
    table::allocate(cs.namespace(|| "table"), &self.layout, self.table.as_deref())
  }

  fn precommitted<CS: ConstraintSystem<t256::Scalar>>(
    &self,
    cs: &mut CS,
    shared: &[AllocatedNum<t256::Scalar>],
  ) -> Result<Vec<AllocatedNum<t256::Scalar>>, SynthesisError> {
    let cells = Cells {
      cells: shared,
      positions: self.layout.positions,
    };
    crate::statement::precommitted(cs, &cells, &self.layout.regions, self.w.as_deref())
  }

  fn num_challenges(&self) -> usize {
    0
  }

  /// Compares the facts of the precommitted segment with the public values.
  fn synthesize<CS: ConstraintSystem<t256::Scalar>>(
    &self,
    cs: &mut CS,
    _: &[AllocatedNum<t256::Scalar>],
    facts: &[AllocatedNum<t256::Scalar>],
    _: Option<&[t256::Scalar]>,
  ) -> Result<(), SynthesisError> {
    let public = self.public_values().ok();
    for (i, fact) in facts.iter().enumerate().take(PUBLIC_LEN) {
      let p = AllocatedNum::alloc_input(cs.namespace(|| format!("public {i}")), || public.as_ref().map(|p| p[i]).ok_or(SynthesisError::AssignmentMissing))?;
      equal(cs.namespace(|| format!("public {i} matches")), &Lc::num(fact), &Lc::num(&p));
    }
    Ok(())
  }
}
