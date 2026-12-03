//! The shared table: signed messages as SHA-256 blocks, one block per position, and the hash
//! state after each block.
//!
//! Adapted from zk-cred-vega's `nymauth_vega/engine/table.rs` (BSD-2-Clause). Differences: the
//! layout is a runtime value with any number of regions, the number of positions is a power of
//! two up to 32, and every region's chain starts from the SHA-256 initial value (no skipped
//! prefix / start state: every message is hashed in full).
//!
//! The step instance at position j checks that compressing block j from the state before it gives
//! the state after it. The core circuit reads the state after a message's last block (its digest)
//! and reads its bytes through windows.

use bellpepper_core::{ConstraintSystem, SynthesisError, num::AllocatedNum};
use ff::Field;
use sha2::compress256;
use vega_prover::provider::pt256::t256;

use crate::vendor::lc::{Lc, from_be};

/// The largest number of positions. Window offsets are range-checked with [`OFFSET_BITS`].
pub const MAX_POSITIONS: usize = 32;
pub const OFFSET_BITS: usize = 11;
const _: () = assert!(64 * MAX_POSITIONS <= 1 << OFFSET_BITS);

pub const CHUNK_BYTES: usize = 16;
pub const CHUNKS_PER_BLOCK: usize = 4;
const CELLS_PER_POSITION: usize = CHUNKS_PER_BLOCK + 2;

/// A run of positions that holds one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Region {
  pub first: usize,
  pub blocks: usize,
}

/// Where the table holds each message and how step instances read it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Layout {
  /// Number of positions (a power of two, at least 2 · per_instance).
  pub positions: usize,
  /// Compressions per step instance (1 or 2). With 2, every region starts at an even position.
  pub per_instance: usize,
  pub regions: Vec<Region>,
}

impl Layout {
  /// Packs regions of the given block capacities, aligned to `per_instance`, into the smallest
  /// power-of-two number of positions (at least 2 step instances).
  pub fn pack(capacities: &[usize], per_instance: usize) -> Self {
    let mut regions = Vec::new();
    let mut next: usize = 0;
    for &blocks in capacities {
      let first = next.div_ceil(per_instance) * per_instance;
      regions.push(Region { first, blocks });
      next = first + blocks;
    }
    let positions = next.max(2 * per_instance).next_power_of_two();
    assert!(positions <= MAX_POSITIONS, "{positions} positions exceed {MAX_POSITIONS}");
    Layout {
      positions,
      per_instance,
      regions,
    }
  }

  pub fn instances(&self) -> usize {
    self.positions / self.per_instance
  }

  pub fn starts_from_iv(&self, j: usize) -> bool {
    self.regions.iter().any(|r| r.first == j)
  }

  pub fn used_blocks(&self) -> usize {
    self.regions.iter().map(|r| r.blocks).sum()
  }
}

pub const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// Index of the block that ends a message of `len` bytes after padding.
pub fn last_block(len: usize) -> usize {
  (len + 8) / 64
}

pub fn pad(message: &[u8]) -> Vec<u8> {
  let mut padded = Vec::with_capacity((message.len() + 9).div_ceil(64) * 64);
  padded.extend_from_slice(message);
  padded.push(0x80);
  while padded.len() % 64 != 56 {
    padded.push(0);
  }
  padded.extend_from_slice(&(8 * message.len() as u64).to_be_bytes());
  padded
}

pub fn state_half(state: &[u8; 32], h: usize) -> t256::Scalar {
  from_be(&state[CHUNK_BYTES * h..CHUNK_BYTES * (h + 1)])
}

pub fn iv_bytes() -> [u8; 32] {
  words_to_bytes(&IV)
}

fn words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
  let mut bytes = [0u8; 32];
  for (i, w) in words.iter().enumerate() {
    bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
  }
  bytes
}

#[allow(deprecated)]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
  compress256(state, &[sha2::digest::generic_array::GenericArray::clone_from_slice(block)]);
}

/// The values of the shared table.
#[derive(Clone, PartialEq, Eq)]
pub struct Table {
  pub blocks: Vec<[u8; 64]>,
  pub states: Vec<[u8; 32]>,
  pub layout: Layout,
}

impl std::fmt::Debug for Table {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "Table({} blocks)", self.blocks.len())
  }
}

impl Table {
  /// Places each message, padded, in its region (messages in the layout's region order).
  pub fn new(layout: Layout, messages: &[&[u8]]) -> Result<Self, String> {
    assert_eq!(messages.len(), layout.regions.len());
    let mut blocks = vec![[0u8; 64]; layout.positions];
    for (region, message) in layout.regions.iter().zip(messages) {
      let padded = pad(message);
      if padded.len() > 64 * region.blocks {
        return Err(format!("a message of {} bytes does not fit in {} blocks", message.len(), region.blocks));
      }
      for (j, block) in padded.chunks(64).enumerate() {
        blocks[region.first + j].copy_from_slice(block);
      }
    }
    let mut state = IV;
    let states = blocks
      .iter()
      .enumerate()
      .map(|(j, block)| {
        if layout.starts_from_iv(j) {
          state = IV;
        }
        compress(&mut state, block);
        words_to_bytes(&state)
      })
      .collect();
    Ok(Table { blocks, states, layout })
  }

  pub fn chunk_value(&self, c: usize) -> t256::Scalar {
    if c < CHUNKS_PER_BLOCK * self.layout.positions {
      let k = c % CHUNKS_PER_BLOCK;
      from_be(&self.blocks[c / CHUNKS_PER_BLOCK][CHUNK_BYTES * k..CHUNK_BYTES * (k + 1)])
    } else {
      t256::Scalar::ZERO
    }
  }

  pub fn state_value(&self, j: usize, h: usize) -> t256::Scalar {
    state_half(&self.states[j], h)
  }

  pub fn state_before_value(&self, j: usize, h: usize) -> t256::Scalar {
    if j == 0 || self.layout.starts_from_iv(j) {
      state_half(&iv_bytes(), h)
    } else {
      self.state_value(j - 1, h)
    }
  }
}

/// Allocates the shared segment: for each position its four chunks and the two halves of the
/// state after it. Step and core circuits both allocate it with this function.
pub fn allocate<CS: ConstraintSystem<t256::Scalar>>(
  mut cs: CS,
  layout: &Layout,
  table: Option<&Table>,
) -> Result<Vec<AllocatedNum<t256::Scalar>>, SynthesisError> {
  let mut cells = Vec::with_capacity(CELLS_PER_POSITION * layout.positions);
  for j in 0..layout.positions {
    for k in 0..CHUNKS_PER_BLOCK {
      let value = table.map(|t| from_be(&t.blocks[j][CHUNK_BYTES * k..CHUNK_BYTES * (k + 1)]));
      cells.push(AllocatedNum::alloc(cs.namespace(|| format!("block {j} chunk {k}")), || {
        value.ok_or(SynthesisError::AssignmentMissing)
      })?);
    }
    for h in 0..2 {
      let value = table.map(|t| state_half(&t.states[j], h));
      cells.push(AllocatedNum::alloc(cs.namespace(|| format!("state {j} half {h}")), || {
        value.ok_or(SynthesisError::AssignmentMissing)
      })?);
    }
  }
  Ok(cells)
}

/// The shared segment as the circuits read it.
pub struct Cells<'a> {
  pub cells: &'a [AllocatedNum<t256::Scalar>],
  pub positions: usize,
}

impl Cells<'_> {
  pub fn chunk(&self, c: usize) -> Lc {
    if c < CHUNKS_PER_BLOCK * self.positions {
      let j = c / CHUNKS_PER_BLOCK;
      Lc::num(&self.cells[CELLS_PER_POSITION * j + c % CHUNKS_PER_BLOCK])
    } else {
      Lc::zero()
    }
  }

  pub fn state(&self, j: usize, h: usize) -> Lc {
    Lc::num(&self.cells[CELLS_PER_POSITION * j + CHUNKS_PER_BLOCK + h])
  }

  pub fn state_before(&self, layout: &Layout, j: usize, h: usize) -> Lc {
    if j == 0 || layout.starts_from_iv(j) {
      Lc::constant(state_half(&iv_bytes(), h))
    } else {
      self.state(j - 1, h)
    }
  }
}
