//! Zero-knowledge proof of an Android Key Attestation chain (WebAuthn `android-key`) on
//! Microsoft's Vega prover. See README.md.

pub mod api;
pub mod attestation;
pub mod core;
pub mod statement;
pub mod step;
pub mod table;
pub mod vector;
pub mod vendor;
pub mod walk;
