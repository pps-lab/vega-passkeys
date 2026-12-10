//! Native verifier for the Node server (`e2e/vega-verifier-worker.js`). Same calls as the
//! `--target nodejs` wasm build (`initVerifier`, `verify`, `initSplitVerifier`, `verifySplit`),
//! so the worker can load either; built natively, verification runs at the speed of the
//! `bench_split` measurement instead of in WebAssembly.
//!
//! Keys are derived from the circuit at init (transparent setup) and kept per depth, one depth
//! at a time, like the wasm build. They live in process-wide statics: the server loads this
//! module in a single worker thread.
//!
//! Verification runs on a thread pool of its own, of at most 32 threads (VEGA_VERIFIER_THREADS
//! sets another number). Rayon's global pool takes every core, and on a large server spreading
//! one verification over all of them is slower than over a few: on a 384-vCPU c8i.96xlarge a
//! split proof takes 340 ms on all of them, 56 ms on 32 and 134 ms on one.

use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;
use pop_vega::api::{self, VerifierKey};
use pop_vega::circuit::TREE_DEPTH;
use std::sync::{Mutex, OnceLock};

const DEFAULT_THREADS: usize = 32;

fn pool() -> &'static rayon::ThreadPool {
  static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
  POOL.get_or_init(|| {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = std::env::var("VEGA_VERIFIER_THREADS")
      .ok()
      .and_then(|v| v.parse::<usize>().ok())
      .filter(|&n| n > 0)
      .unwrap_or(DEFAULT_THREADS.min(cores));
    rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("verifier thread pool")
  })
}

/// Threads the verifier runs on.
#[napi(js_name = "verifierThreads")]
pub fn verifier_threads() -> u32 {
  pool().current_num_threads() as u32
}

static VK: Mutex<Option<(usize, VerifierKey)>> = Mutex::new(None);
static SIG_VK: Mutex<Option<VerifierKey>> = Mutex::new(None);
static ACC_VK: Mutex<Option<(usize, VerifierKey)>> = Mutex::new(None);

fn err(e: impl std::fmt::Display) -> napi::Error {
  napi::Error::from_reason(e.to_string())
}

fn depth_of(depth: Option<u32>) -> usize {
  depth.map_or(TREE_DEPTH, |d| d as usize)
}

/// Derives the verifier key of the combined proof for a Merkle depth (default 20). Idempotent per depth.
#[napi(js_name = "initVerifier")]
pub fn init_verifier(depth: Option<u32>) -> napi::Result<()> {
  let depth = depth_of(depth);
  let mut vk = VK.lock().map_err(err)?;
  if !matches!(&*vk, Some((d, _)) if *d == depth) {
    *vk = None;
    let (_pk, key) = pool().install(|| api::setup_with_depth(depth)).map_err(err)?;
    *vk = Some((depth, key));
  }
  Ok(())
}

/// Verifies a combined proof for a Merkle depth (default 20); returns its public values
/// `[challenge_hi, challenge_lo, root]` as hex, or throws.
#[napi]
pub fn verify(proof: Uint8Array, depth: Option<u32>) -> napi::Result<Vec<String>> {
  init_verifier(depth)?;
  let vk = VK.lock().map_err(err)?;
  pool().install(|| api::verify(&vk.as_ref().expect("initialized").1, &proof)).map_err(err)
}

/// Derives the verifier keys of the split proof: the signature half and the accumulator half
/// at a Merkle depth. Idempotent per depth.
#[napi(js_name = "initSplitVerifier")]
pub fn init_split_verifier(depth: u32) -> napi::Result<()> {
  let depth = depth as usize;
  let mut sig = SIG_VK.lock().map_err(err)?;
  if sig.is_none() {
    *sig = Some(pool().install(api::setup_signature).map_err(err)?.1);
  }
  let mut acc = ACC_VK.lock().map_err(err)?;
  if !matches!(&*acc, Some((d, _)) if *d == depth) {
    *acc = None;
    let (_pk, key) = pool().install(|| api::setup_accumulator(depth)).map_err(err)?;
    *acc = Some((depth, key));
  }
  Ok(())
}

/// Verifies a split proof at a Merkle depth: both halves, and that they carry the same blinded
/// link. Returns `[challenge_hi, challenge_lo, root]` as hex, or throws.
#[napi(js_name = "verifySplit")]
pub fn verify_split(signature_proof: Uint8Array, accumulator_proof: Uint8Array, depth: u32) -> napi::Result<Vec<String>> {
  init_split_verifier(depth)?;
  let sig_vk = SIG_VK.lock().map_err(err)?;
  let acc_vk = ACC_VK.lock().map_err(err)?;
  let (sig, acc) = pool().install(|| {
    (
      api::verify(sig_vk.as_ref().expect("initialized"), &signature_proof),
      api::verify(&acc_vk.as_ref().expect("initialized").1, &accumulator_proof),
    )
  });
  let (sig, acc) = (sig.map_err(err)?, acc.map_err(err)?);
  let [hi, lo, sig_link] = <[String; 3]>::try_from(sig).map_err(|_| err("signature proof: expected 3 public values"))?;
  let [acc_link, root] = <[String; 2]>::try_from(acc).map_err(|_| err("accumulator proof: expected 2 public values"))?;
  if sig_link != acc_link {
    return Err(err("the two halves carry different links"));
  }
  Ok(vec![hi, lo, root])
}
