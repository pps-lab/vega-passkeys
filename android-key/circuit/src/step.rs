//! The step circuit: SHA-256 compressions at a public position of the shared table.
//!
//! Adapted from zk-cred-vega's `nymauth_vega/engine/step.rs` (BSD-2-Clause) for the runtime
//! [`Layout`]. Every step instance has the same rules; the instance at position j reads block j,
//! the state before it and the state after it through a one-hot selector whose index is the
//! public position, and checks the compression. The verifier checks instance j reports j.
//!
//! All rules are in the precommitted segment; the rest segment is empty, so Vega caches the step
//! matrix-vector products at prep time.

use std::sync::Arc;

use bellpepper::gadgets::{sha256::sha256_compression_function, uint32::UInt32};
use bellpepper_core::{ConstraintSystem, SynthesisError, boolean::Boolean, num::AllocatedNum};
use vega_prover::provider::{T256HyraxEngine, pt256::t256};
use vega_prover::traits::circuit::VegaCircuit;

use crate::vendor::bits::{bits, pack};
use crate::vendor::lc::{Lc, equal, low_bytes};
use crate::vendor::select::{OneHot, one_hot_values, select_values};
use crate::vendor::sha256;
use crate::vendor::values::Values;
use crate::table::{self, CHUNK_BYTES, CHUNKS_PER_BLOCK, Cells, Layout, Table};

#[derive(Clone, Debug)]
pub struct Step {
  pub position: usize,
  pub table: Option<Arc<Table>>,
  pub layout: Layout,
}

impl Step {
  pub fn blank(layout: Layout, position: usize) -> Self {
    Step { position, table: None, layout }
  }

  pub fn new(position: usize, table: Arc<Table>) -> Self {
    let layout = table.layout.clone();
    Step {
      position,
      table: Some(table),
      layout,
    }
  }

  /// All step instances of a table.
  pub fn all(table: &Arc<Table>) -> Vec<Step> {
    (0..table.layout.instances()).map(|i| Step::new(i, table.clone())).collect()
  }

  fn precommitted_values(&self) -> Result<Values, SynthesisError> {
    let table = self.table.as_deref().ok_or(SynthesisError::AssignmentMissing)?;
    let layout = &self.layout;
    let mut values = Values::with_capacity(1 << 15);
    one_hot_values(&mut values, layout.instances(), self.position);
    let mut result = None;
    for k in 0..layout.per_instance {
      let (_, words) = compression_values(&mut values, table, layout, self.position, k, result.take());
      result = Some(words);
    }
    Ok(values)
  }
}

fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
  std::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().expect("4 bytes")))
}

fn compression_values(
  values: &mut Values,
  table: &Table,
  layout: &Layout,
  index: usize,
  k: usize,
  before: Option<[u32; 8]>,
) -> ([u8; 64], [u32; 8]) {
  let n = layout.instances();
  let position = |i: usize| layout.per_instance * i + k;

  let mut block = [0u8; 64];
  for c in 0..CHUNKS_PER_BLOCK {
    let chunk = select_values(values, n, index, |i| table.chunk_value(CHUNKS_PER_BLOCK * position(i) + c));
    let bytes = low_bytes(&chunk);
    values.byte_bits(&bytes);
    block[CHUNK_BYTES * c..CHUNK_BYTES * (c + 1)].copy_from_slice(&bytes);
  }

  let state = match before {
    Some(words) => words,
    None => {
      let mut state = [0u8; 32];
      for h in 0..2 {
        let half = select_values(values, n, index, |i| table.state_before_value(position(i), h));
        let bytes = low_bytes(&half);
        values.byte_bits(&bytes);
        state[CHUNK_BYTES * h..CHUNK_BYTES * (h + 1)].copy_from_slice(&bytes);
      }
      words(&state)
    }
  };

  let after = sha256::compression(values, &words(&block), &state);
  for h in 0..2 {
    select_values(values, n, index, |i| table.state_value(position(i), h));
  }
  (block, after)
}

fn compression<CS: ConstraintSystem<t256::Scalar>>(
  cs: &mut CS,
  cells: &Cells,
  layout: &Layout,
  selector: &OneHot,
  k: usize,
  before: Option<Vec<UInt32>>,
) -> Result<(Vec<Boolean>, Vec<UInt32>), SynthesisError> {
  let positions: Vec<usize> = (0..layout.instances()).map(|i| layout.per_instance * i + k).collect();

  let mut block = Vec::with_capacity(512);
  for c in 0..CHUNKS_PER_BLOCK {
    let entries: Vec<Lc> = positions.iter().map(|&j| cells.chunk(CHUNKS_PER_BLOCK * j + c)).collect();
    let chunk = selector.select(cs.namespace(|| format!("chunk {c}")), &entries)?;
    block.extend(bits(cs.namespace(|| format!("chunk {c} bits")), &chunk, 128)?);
  }

  let words = match before {
    Some(words) => words,
    None => {
      let mut before = Vec::with_capacity(256);
      for h in 0..2 {
        let entries: Vec<Lc> = positions.iter().map(|&j| cells.state_before(layout, j, h)).collect();
        let half = selector.select(cs.namespace(|| format!("state before half {h}")), &entries)?;
        before.extend(bits(cs.namespace(|| format!("state before half {h} bits")), &half, 128)?);
      }
      before.chunks(32).map(UInt32::from_bits_be).collect()
    }
  };

  let words = sha256_compression_function(cs.namespace(|| "compression"), &block, &words)?;
  let after: Vec<Boolean> = words.iter().cloned().flat_map(UInt32::into_bits_be).collect();

  for h in 0..2 {
    let entries: Vec<Lc> = positions.iter().map(|&j| cells.state(j, h)).collect();
    let half = selector.select(cs.namespace(|| format!("state after half {h}")), &entries)?;
    let computed = pack(&after[128 * h..128 * (h + 1)]);
    equal(cs.namespace(|| format!("state after half {h} matches")), &computed, &half);
  }
  Ok((block, words))
}

impl VegaCircuit<T256HyraxEngine> for Step {
  fn public_values(&self) -> Result<Vec<t256::Scalar>, SynthesisError> {
    Ok(vec![t256::Scalar::from(self.position as u64)])
  }

  fn shared<CS: ConstraintSystem<t256::Scalar>>(&self, cs: &mut CS) -> Result<Vec<AllocatedNum<t256::Scalar>>, SynthesisError> {
    table::allocate(cs.namespace(|| "table"), &self.layout, self.table.as_deref())
  }

  fn precommitted<CS: ConstraintSystem<t256::Scalar>>(
    &self,
    cs: &mut CS,
    shared: &[AllocatedNum<t256::Scalar>],
  ) -> Result<Vec<AllocatedNum<t256::Scalar>>, SynthesisError> {
    if cs.is_witness_generator() {
      cs.extend_inputs(&[t256::Scalar::from(self.position as u64)]);
      cs.extend_aux(&self.precommitted_values()?.0);
      return Ok(vec![]);
    }
    let cells = Cells {
      cells: shared,
      positions: self.layout.positions,
    };
    let layout = &self.layout;
    let position = AllocatedNum::alloc_input(cs.namespace(|| "position"), || Ok(t256::Scalar::from(self.position as u64)))?;
    let selector = OneHot::alloc(cs.namespace(|| "selector"), layout.instances(), Some(self.position))?;
    equal(cs.namespace(|| "selected position"), &selector.index(), &Lc::num(&position));
    let mut result = None;
    for k in 0..layout.per_instance {
      let cs = &mut cs.namespace(|| format!("compression {k}"));
      let (_, words) = compression(cs, &cells, layout, &selector, k, result.take())?;
      result = Some(words);
    }
    Ok(vec![])
  }

  fn num_challenges(&self) -> usize {
    0
  }

  fn synthesize<CS: ConstraintSystem<t256::Scalar>>(
    &self,
    _: &mut CS,
    _: &[AllocatedNum<t256::Scalar>],
    _: &[AllocatedNum<t256::Scalar>],
    _: Option<&[t256::Scalar]>,
  ) -> Result<(), SynthesisError> {
    Ok(())
  }
}
