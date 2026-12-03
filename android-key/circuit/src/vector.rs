//! Test vectors: a JSON file with base64url `clientDataJSON` and `attestationObject`, and the
//! hex public key of cert [2] (`rootCaPublicKey`, x || y). If the key is absent it is read from
//! x5c[2]'s SubjectPublicKeyInfo.

use base64::Engine;
use serde::Deserialize;

use crate::attestation::{Attestation, Cert};

#[derive(Deserialize)]
struct Raw {
  #[serde(rename = "clientDataJSON")]
  client_data_json: String,
  #[serde(rename = "attestationObject")]
  attestation_object: String,
  #[serde(rename = "rootCaPublicKey")]
  root_ca_public_key: Option<String>,
}

pub struct Vector {
  pub attestation: Attestation,
  pub key2: ([u8; 32], [u8; 32]),
}

pub fn b64(s: &str) -> Result<Vec<u8>, String> {
  let s = s.trim_end_matches('=');
  base64::engine::general_purpose::URL_SAFE_NO_PAD
    .decode(s)
    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
    .map_err(|e| e.to_string())
}

pub fn from_parts(attestation_object: &[u8], client_data_json: &[u8], key2: Option<([u8; 32], [u8; 32])>) -> Result<Vector, String> {
  let attestation = Attestation::parse(attestation_object, client_data_json)?;
  let key2 = match key2 {
    Some(k) => k,
    None => Cert::parse(&attestation.x5c[2])?.key.ok_or("cert [2] key is not P-256")?,
  };
  Ok(Vector { attestation, key2 })
}

pub fn from_json(json: &str) -> Result<Vector, String> {
  let raw: Raw = serde_json::from_str(json).map_err(|e| e.to_string())?;
  let key2 = match raw.root_ca_public_key {
    Some(h) => {
      let b = hex::decode(h).map_err(|e| e.to_string())?;
      if b.len() != 64 {
        return Err("rootCaPublicKey must be 64 bytes".into());
      }
      Some((b[..32].try_into().unwrap(), b[32..].try_into().unwrap()))
    }
    None => None,
  };
  from_parts(&b64(&raw.attestation_object)?, &b64(&raw.client_data_json)?, key2)
}
