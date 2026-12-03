//! The deployed circuits' fingerprints. Two builds with the same verifier-key digest prove the same
//! R1CS, so a change to any of these constraints, intended or not, fails here. An intended change
//! means new keys for the server, widget and iOS app, which must then update together: update the
//! digest below in the same commit. `cargo run --release --example vk_digest` prints them.
//! Setup at depth 20 is slow in debug; run with --release.
use pop_vega::api;
use pop_vega::circuit::TREE_DEPTH;
use vega_prover::traits::snark::DigestHelperTrait;

const DEPTH: usize = 20;

/// `PopCircuit`, the combined proof.
const COMBINED: [u8; 32] = [
  99, 127, 236, 11, 220, 220, 77, 81, 229, 101, 118, 96, 138, 231, 201, 41, 133, 19, 16, 73, 226, 197, 224,
  88, 175, 97, 13, 175, 63, 149, 242, 145,
];
/// `LimitCircuit`: at most N uses per epoch.
const LIMIT: [u8; 32] = [
  103, 63, 68, 105, 167, 68, 17, 52, 210, 249, 147, 235, 53, 238, 122, 75, 201, 250, 198, 77, 233, 130, 127,
  164, 207, 129, 103, 43, 74, 213, 55, 0,
];
/// The entry circuit: an event entry, with the device's entry hash as a public output.
const ENTRY: [u8; 32] = [
  119, 20, 225, 140, 147, 83, 211, 19, 34, 250, 149, 227, 106, 86, 144, 97, 155, 238, 144, 45, 239, 240, 80,
  2, 38, 22, 142, 165, 128, 74, 151, 108,
];
/// `EnrolledCircuit`: the plain check over the limit tree.
const ENROLLED: [u8; 32] = [
  41, 47, 182, 139, 57, 173, 155, 207, 166, 221, 42, 164, 246, 38, 130, 200, 4, 8, 65, 39, 88, 219, 200, 60,
  162, 155, 191, 41, 140, 242, 174, 170,
];

fn bytes(digest: impl std::fmt::Debug) -> String {
  format!("{digest:?}")
}

#[test]
fn deployed_depth_is_20() {
  assert_eq!(TREE_DEPTH, DEPTH, "the deployed tree depth changed: the digests below are for depth 20");
}

#[test]
fn combined_circuit_is_unchanged() {
  let (_pk, vk) = api::setup_with_depth(DEPTH).unwrap();
  assert_eq!(bytes(vk.digest().unwrap()), bytes(COMBINED), "PopCircuit's constraints changed");
}

#[test]
fn limit_circuit_is_unchanged() {
  let (_pk, vk) = api::setup_limit(DEPTH).unwrap();
  assert_eq!(bytes(vk.digest().unwrap()), bytes(LIMIT), "LimitCircuit's constraints changed");
}

#[test]
fn entry_circuit_is_unchanged() {
  let (_pk, vk) = api::setup_entry(DEPTH).unwrap();
  assert_eq!(bytes(vk.digest().unwrap()), bytes(ENTRY), "the entry circuit's constraints changed");
}

#[test]
fn enrolled_circuit_is_unchanged() {
  let (_pk, vk) = api::setup_enrolled(DEPTH).unwrap();
  assert_eq!(bytes(vk.digest().unwrap()), bytes(ENROLLED), "EnrolledCircuit's constraints changed");
}
