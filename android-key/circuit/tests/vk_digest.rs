//! Pins the verifier key's digest. proof-of-person's prover and verifier derive their keys from this
//! circuit, so a change here changes what is deployed. If the change is intended, update the value
//! and rebuild both together.

use vega_prover::traits::snark::DigestHelperTrait;

const DEPLOYED: &str = "[16, 165, 55, 254, 76, 112, 157, 15, 209, 184, 10, 201, 218, 107, 56, 67, 141, 30, 221, 174, 223, 227, 222, 150, 252, 191, 115, 107, 163, 66, 14, 33]";

#[test]
fn vk_digest() {
  let keys = android_key::api::setup().unwrap();
  let d = format!("{:?}", keys.vk.digest().unwrap());
  assert_eq!(d, DEPLOYED, "the circuit changed");
}
