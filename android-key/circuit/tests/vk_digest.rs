//! Pins the verifier key's digest. proof-of-person's prover and verifier derive their keys from this
//! circuit, so a change here changes what is deployed. If the change is intended, update the value
//! and rebuild both together.

use vega_prover::traits::snark::DigestHelperTrait;

const DEPLOYED: &str = "[185, 66, 77, 14, 52, 194, 9, 197, 47, 254, 97, 204, 136, 131, 79, 120, 111, 44, 89, 252, 246, 121, 193, 28, 191, 177, 240, 101, 119, 251, 22, 135]";

#[test]
fn vk_digest() {
  let keys = android_key::api::setup().unwrap();
  let d = format!("{:?}", keys.vk.digest().unwrap());
  assert_eq!(d, DEPLOYED, "the circuit changed");
}
