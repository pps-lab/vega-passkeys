//! Gadgets vendored from sirosfoundation/zk-cred-vega at 6bc2622, `src/nymauth_vega/engine/gadgets`
//! (BSD-2-Clause, see `LICENSE-zk-cred-vega`). Not the same code as `core/src/vendor`, which comes
//! from the crate's older, bignat-based ECDSA. Unaudited.
//!
//! Local changes: module paths; `window::Message::last_index`; `values` zeroes its slots in place
//! of the crate's `app::wipe`, and its tests are left out.

pub mod bits;
pub mod lc;
pub mod p256;
pub mod select;
pub mod sha256;
pub mod values;
pub mod window;
