//! The precommitted segment of the core: everything that does not involve a public value. Every
//! field is reached by a DER walk anchored at byte 0 of each signed certificate (`walk.rs`).
//! Returns the facts the rest segment compares with the public values: cdh (2 halves), key2 (x, y),
//! the session window start and end (YYYYMMDDHHMMSS).
//!
//! - authData ‖ cdh: cdh is the signed message's last 32 bytes; flags UP and UV set, BE and BS
//!   clear. authData's rpIdHash is not compared with anything: cdh binds the attestation to
//!   clientDataJSON (attestationChallenge and attStmt.sig), whose origin the verifier checks.
//! - Leaf (TBS0): the subjectPublicKeyInfo is the 7th element of the TBSCertificate (key0); the
//!   extensions are the 8th and last; the attestation extension is one of them (OID
//!   1.3.6.1.4.1.11129.2.1.17, not critical); its KeyDescription has eight fields;
//!   attestationSecurityLevel and keyMintSecurityLevel are TEE or StrongBox; attestationChallenge
//!   is exactly the 32 bytes of cdh; every item of both authorization lists is walked;
//!   noAuthRequired is in neither; hardwareEnforced has origin = GENERATED, userAuthType ≠ 0,
//!   purpose containing SIGN, rootOfTrust with deviceLocked TRUE and verifiedBootState Verified;
//!   softwareEnforced's attestationApplicationId lists only com.google.android.gms / .gsf (gms
//!   present) and exactly one signing digest, Play Services'.
//! - cert [1] (TBS1): key1 is its subjectPublicKeyInfo; its validity overlaps the session's window:
//!   notBefore ≤ end and start ≤ notAfter (UTCTime).
//! - Signatures: attStmt.sig under key0 over SHA-256(authData ‖ cdh), cert [0] under key1, cert [1]
//!   under key2.

use bellpepper_core::{ConstraintSystem, SynthesisError, num::AllocatedNum};
use ff::Field;
use vega_prover::provider::pt256::t256;

use crate::attestation::P256_SPKI_PREFIX;
use crate::core::{Witness, auth_part};
use crate::vendor::bits::{bits, decimal, digest_bits, expect, pack_bytes, range_check};
use crate::vendor::lc::{Lc, equal, from_be, mul, nonzero, product, to_num};
use crate::vendor::p256::{Point, verify};
use crate::vendor::select::OneHot;
use crate::vendor::window::Message;
use crate::table::{self, Cells, Region};
use crate::walk::{self as wk, Node, W};

const ATTEST_OID_BODY: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11];
const GMS_PREFIX: &[u8] = b"com.google.android.";
const GMS_DIGEST: [u8; 32] = [
  0xf0, 0xfd, 0x6c, 0x5b, 0x41, 0x0f, 0x25, 0xcb, 0x25, 0xc3, 0xb5, 0x33, 0x46, 0xc8, 0x97, 0x2f, 0xae, 0x30, 0xf8, 0xee, 0x74, 0x11, 0xdf, 0x91, 0x04, 0x80,
  0xad, 0x6b, 0x2d, 0x60, 0xdb, 0x83,
];
/// The packed last three bytes of the package name.
fn tail(s: &[u8; 3]) -> u64 {
  ((s[0] as u64) << 16) | ((s[1] as u64) << 8) | s[2] as u64
}

fn one() -> Lc {
  Lc::constant(t256::Scalar::ONE)
}

/// The root TBSCertificate SEQUENCE at offset 0 and its eight elements. Returns them; element 6
/// (subjectPublicKeyInfo) is read 91 bytes wide.
fn tbs_top<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, m: &Message, top: Option<&[usize]>) -> Result<(Node, Vec<Node>), SynthesisError> {
  let root = wk::node(cs.namespace(|| "TBSCertificate"), m, top.map(|_| 0), W)?;
  equal(cs.namespace(|| "TBSCertificate at 0"), &root.at, &Lc::zero());
  wk::expect_first(cs.namespace(|| "TBSCertificate is a SEQUENCE"), &root, 0x30);
  let ats: Vec<Option<usize>> = (0..8).map(|i| top.map(|t| t[i])).collect();
  let widths = [W, W, W, W, W, W, 91, W];
  let kids = wk::fixed(cs.namespace(|| "top"), m, &root.content, Some(&root.end), &ats, &widths)?;
  for (i, b) in [0xa0u8, 0x02, 0x30, 0x30, 0x30, 0x30, 0x30, 0xa3].iter().enumerate() {
    wk::expect_first(cs.namespace(|| format!("top {i} type")), &kids[i], *b);
  }
  Ok((root, kids))
}

/// key = the P-256 point in an SPKI element read 91 bytes wide.
fn spki_key<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, n: &Node) -> Point {
  equal(cs.namespace(|| "SPKI length"), &n.len, &Lc::small(89));
  wk::short_header(cs.namespace(|| "SPKI header"), n);
  expect(cs.namespace(|| "SPKI prefix"), &n.b[..27], &P256_SPKI_PREFIX);
  Point {
    x: pack_bytes(&n.b[27..59]),
    y: pack_bytes(&n.b[59..91]),
  }
}

/// The single element filling `parent` (an EXPLICIT tag's content, an OCTET STRING's content).
fn only_child<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, m: &Message, start: &Lc, end: &Lc, at: Option<usize>, w: usize) -> Result<Node, SynthesisError> {
  let mut v = wk::fixed(cs.namespace(|| "only child"), m, start, Some(end), &[at], &[w])?;
  Ok(v.remove(0))
}

/// The UTCTime `YYMMDDHHMMSSZ` in a 15-byte-wide node, as YYYYMMDDHHMMSS (2000–2049).
fn utc_time<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, n: &Node) -> Lc {
  wk::expect_first(cs.namespace(|| "UTCTime"), n, 0x17);
  wk::short_header(cs.namespace(|| "UTCTime header"), n);
  equal(cs.namespace(|| "13 bytes"), &n.len, &Lc::small(13));
  equal(cs.namespace(|| "Z"), &n.b[14], &Lc::small(b'Z' as u64));
  decimal(&n.b[2..14]) + &Lc::constant(t256::Scalar::from(20_000_000_000_000u64))
}

pub fn precommitted<CS: ConstraintSystem<t256::Scalar>>(
  cs: &mut CS,
  cells: &Cells,
  regions: &[Region],
  w: Option<&Witness>,
) -> Result<Vec<AllocatedNum<t256::Scalar>>, SynthesisError> {
  let lp = w.map(|w| w.leaf_plan.as_ref().ok_or(SynthesisError::AssignmentMissing)).transpose()?;
  let cp = w.map(|w| w.cert1_plan.as_ref().ok_or(SynthesisError::AssignmentMissing)).transpose()?;

  // --- authData ‖ cdh ---
  let (auth_digest, cdh) = auth_part(cs.namespace(|| "auth"), cells, regions[0], w)?;
  let (auth_msg, _) = Message::open(cs.namespace(|| "auth header"), cells, regions[0], w.map(|w| table::last_block(w.auth_msg.len())))?;
  let head = auth_msg.read(cs.namespace(|| "rpIdHash and flags"), w.map(|_| 0), 33)?;
  equal(cs.namespace(|| "authData header at 0"), &head.offset, &Lc::zero());
  let flags = bits(cs.namespace(|| "flags"), &head.bytes[32], 8)?;
  // Most significant first: bit k (value 2^k) is flags[7 − k]. UP = 0x01, UV = 0x04, BE = 0x08, BS = 0x10.
  equal(cs.namespace(|| "UP"), &Lc::bit(&flags[7]), &one());
  equal(cs.namespace(|| "UV"), &Lc::bit(&flags[5]), &one());
  equal(cs.namespace(|| "BE clear"), &Lc::bit(&flags[4]), &Lc::zero());
  equal(cs.namespace(|| "BS clear"), &Lc::bit(&flags[3]), &Lc::zero());
  // authData's attested credential key is not compared with key0. The verifier never sees authData
  // and creates no account from the proof, so it doesn't need to be; add the check if that changes.

  // --- Leaf ---
  let (m0, digest0) = Message::open(cs.namespace(|| "tbs0"), cells, regions[1], w.map(|w| table::last_block(w.tbs0.len())))?;
  let (_, top0) = tbs_top(cs.namespace(|| "top"), &m0, lp.map(|p| p.tbs.top.as_slice()))?;
  let key0 = spki_key(cs.namespace(|| "key0"), &top0[6]);

  // Extensions: [3] { SEQUENCE OF Extension }, the attestation extension among them.
  let ext_seq = only_child(cs.namespace(|| "extensions"), &m0, &top0[7].content, &top0[7].end, lp.map(|p| p.ext_seq), W)?;
  wk::expect_first(cs.namespace(|| "extensions SEQUENCE"), &ext_seq, 0x30);
  let (exts, ext_act) = wk::list(cs.namespace(|| "extension list"), &m0, &ext_seq, &lp.map(|p| p.ext.clone()).unwrap_or(vec![None; wk::MAX_EXT]), lp.map(|p| p.ext_count), W)?;
  let att = wk::pick(cs.namespace(|| "attestation extension"), &exts, &ext_act, lp.map(|p| p.att), 16)?;
  let parts = wk::fixed(cs.namespace(|| "attestation extension parts"), &m0, &att.content, Some(&att.end), &[lp.map(|p| p.oid), lp.map(|p| p.octet)], &[12, W])?;
  wk::expect_first(cs.namespace(|| "OID"), &parts[0], 0x06);
  equal(cs.namespace(|| "OID length"), &parts[0].len, &Lc::small(10));
  expect(cs.namespace(|| "attestation OID"), &parts[0].b[2..12], &ATTEST_OID_BODY);
  wk::expect_first(cs.namespace(|| "extnValue"), &parts[1], 0x04);
  let kd = only_child(cs.namespace(|| "KeyDescription"), &m0, &parts[1].content, &parts[1].end, lp.map(|p| p.kd), W)?;
  wk::expect_first(cs.namespace(|| "KeyDescription SEQUENCE"), &kd, 0x30);
  let kd_ats: Vec<Option<usize>> = (0..8).map(|i| lp.map(|p| p.kd_fields[i])).collect();
  let f = wk::fixed(cs.namespace(|| "KeyDescription fields"), &m0, &kd.content, Some(&kd.end), &kd_ats, &[W, W, W, W, 34, W, W, W])?;
  wk::expect_first(cs.namespace(|| "attestationVersion"), &f[0], 0x02);
  let sl = wk::small_value(cs.namespace(|| "attestationSecurityLevel"), &f[1], 0x0a);
  wk::hardware_level(cs.namespace(|| "attestation level is hardware"), &sl);
  wk::expect_first(cs.namespace(|| "keyMintVersion"), &f[2], 0x02);
  let kl = wk::small_value(cs.namespace(|| "keyMintSecurityLevel"), &f[3], 0x0a);
  wk::hardware_level(cs.namespace(|| "KeyMint level is hardware"), &kl);
  wk::expect_first(cs.namespace(|| "challenge OCTET STRING"), &f[4], 0x04);
  equal(cs.namespace(|| "challenge is 32 bytes"), &f[4].len, &Lc::small(32));
  wk::short_header(cs.namespace(|| "challenge header"), &f[4]);
  equal(cs.namespace(|| "challenge hi"), &pack_bytes(&f[4].b[2..18]), &cdh[0]);
  equal(cs.namespace(|| "challenge lo"), &pack_bytes(&f[4].b[18..34]), &cdh[1]);
  wk::expect_first(cs.namespace(|| "uniqueId"), &f[5], 0x04);
  wk::expect_first(cs.namespace(|| "softwareEnforced"), &f[6], 0x30);
  wk::expect_first(cs.namespace(|| "hardwareEnforced"), &f[7], 0x30);

  // softwareEnforced: every item; no noAuthRequired; the attesting app.
  let (sw, sw_act) = wk::list(cs.namespace(|| "softwareEnforced items"), &m0, &f[6], &lp.map(|p| p.sw.clone()).unwrap_or(vec![None; wk::MAX_SW]), lp.map(|p| p.sw_count), W)?;
  wk::context_constructed(cs.namespace(|| "sw tags"), &sw, &sw_act)?;
  wk::absent(cs.namespace(|| "sw noAuthRequired"), &sw, &sw_act, wk::TAG_NO_AUTH)?;
  let app = wk::pick(cs.namespace(|| "attestationApplicationId"), &sw, &sw_act, lp.map(|p| p.app), wk::TAG_APP_ID)?;
  let app_octet = only_child(cs.namespace(|| "app OCTET STRING"), &m0, &app.content, &app.end, lp.map(|p| p.app_octet), W)?;
  wk::expect_first(cs.namespace(|| "app OCTET STRING type"), &app_octet, 0x04);
  let app_seq = only_child(cs.namespace(|| "app SEQUENCE"), &m0, &app_octet.content, &app_octet.end, lp.map(|p| p.app_seq), W)?;
  wk::expect_first(cs.namespace(|| "app SEQUENCE type"), &app_seq, 0x30);
  let sets = wk::fixed(cs.namespace(|| "app sets"), &m0, &app_seq.content, Some(&app_seq.end), &[lp.map(|p| p.app_sets[0]), lp.map(|p| p.app_sets[1])], &[W, W])?;
  wk::expect_first(cs.namespace(|| "packages SET"), &sets[0], 0x31);
  wk::expect_first(cs.namespace(|| "digests SET"), &sets[1], 0x31);
  let (pkgs, pkg_act) = wk::list(cs.namespace(|| "packages"), &m0, &sets[0], &lp.map(|p| p.pkgs.clone()).unwrap_or(vec![None; wk::MAX_PKG]), lp.map(|p| p.pkg_count), W)?;
  let gms = tail(b"gms");
  let gsf = tail(b"gsf");
  let mut tails = Vec::with_capacity(pkgs.len());
  for (i, (pkg, a)) in pkgs.iter().zip(&pkg_act).enumerate() {
    let mut c = cs.namespace(|| format!("package {i}"));
    let active = lp.map(|p| i < p.pkg_count).unwrap_or(false);
    let at = |k: usize| lp.map(|p| if active { p.pkg_fields[i][k] } else { 0 });
    wk::gated_equal(c.namespace(|| "SEQUENCE"), a, &pkg.first, &Lc::small(0x30));
    let name = wk::node(c.namespace(|| "name"), &m0, at(0), 24)?;
    let ver = wk::node(c.namespace(|| "version"), &m0, at(1), W)?;
    wk::gated_equal(c.namespace(|| "name position"), a, &name.at, &pkg.content);
    wk::gated_equal(c.namespace(|| "version position"), a, &ver.at, &name.end);
    wk::gated_equal(c.namespace(|| "two fields"), a, &ver.end, &pkg.end);
    wk::gated_equal(c.namespace(|| "name type"), a, &name.first, &Lc::small(0x04));
    wk::gated_equal(c.namespace(|| "name length"), a, &name.len, &Lc::small(22));
    wk::gated_equal(c.namespace(|| "name short header"), a, &(&name.content - &name.at), &Lc::small(2));
    wk::gated_equal(c.namespace(|| "name prefix a"), a, &pack_bytes(&name.b[2..18]), &Lc::constant(from_be(&GMS_PREFIX[..16])));
    wk::gated_equal(c.namespace(|| "name prefix b"), a, &pack_bytes(&name.b[18..21]), &Lc::constant(from_be(&GMS_PREFIX[16..19])));
    let t = pack_bytes(&name.b[21..24]);
    let g = mul(c.namespace(|| "gated tail"), a, &(&t - &Lc::small(gms)))?;
    product(c.namespace(|| "gms or gsf"), &g, &(&t - &Lc::small(gsf)), &Lc::zero());
    tails.push(t);
  }
  let which = OneHot::alloc(cs.namespace(|| "gms package"), pkgs.len(), lp.map(|p| p.gms))?;
  let sel1 = which.select(cs.namespace(|| "gms active"), &pkg_act)?;
  equal(cs.namespace(|| "gms package active"), &sel1, &one());
  let sel2 = which.select(cs.namespace(|| "gms tail"), &tails)?;
  equal(cs.namespace(|| "gms listed"), &sel2, &Lc::small(gms));
  let digest = only_child(cs.namespace(|| "signing digest"), &m0, &sets[1].content, &sets[1].end, lp.map(|p| p.digest), 34)?;
  wk::expect_first(cs.namespace(|| "digest OCTET STRING"), &digest, 0x04);
  equal(cs.namespace(|| "digest is 32 bytes"), &digest.len, &Lc::small(32));
  wk::short_header(cs.namespace(|| "digest header"), &digest);
  expect(cs.namespace(|| "Play Services signing digest"), &digest.b[2..34], &GMS_DIGEST);

  // hardwareEnforced: every item; no noAuthRequired; origin, userAuthType, rootOfTrust, purpose.
  let (hw, hw_act) = wk::list(cs.namespace(|| "hardwareEnforced items"), &m0, &f[7], &lp.map(|p| p.hw.clone()).unwrap_or(vec![None; wk::MAX_HW]), lp.map(|p| p.hw_count), W)?;
  wk::context_constructed(cs.namespace(|| "hw tags"), &hw, &hw_act)?;
  wk::absent(cs.namespace(|| "hw noAuthRequired"), &hw, &hw_act, wk::TAG_NO_AUTH)?;
  let origin = wk::pick(cs.namespace(|| "origin"), &hw, &hw_act, lp.map(|p| p.origin), wk::TAG_ORIGIN)?;
  let ov = only_child(cs.namespace(|| "origin value"), &m0, &origin.content, &origin.end, lp.map(|p| p.origin_value), W)?;
  let ov = wk::small_value(cs.namespace(|| "origin INTEGER"), &ov, 0x02);
  equal(cs.namespace(|| "origin GENERATED"), &ov, &Lc::zero());
  let ua = wk::pick(cs.namespace(|| "userAuthType"), &hw, &hw_act, lp.map(|p| p.user_auth), wk::TAG_USER_AUTH)?;
  let uv = only_child(cs.namespace(|| "userAuthType value"), &m0, &ua.content, &ua.end, lp.map(|p| p.user_auth_value), W)?;
  let uv = wk::small_value(cs.namespace(|| "userAuthType INTEGER"), &uv, 0x02);
  nonzero(cs.namespace(|| "userAuthType nonzero"), &uv)?;
  let rot = wk::pick(cs.namespace(|| "rootOfTrust"), &hw, &hw_act, lp.map(|p| p.rot), wk::TAG_ROOT_OF_TRUST)?;
  let rot_seq = only_child(cs.namespace(|| "rootOfTrust SEQUENCE"), &m0, &rot.content, &rot.end, lp.map(|p| p.rot_seq), W)?;
  wk::expect_first(cs.namespace(|| "rootOfTrust type"), &rot_seq, 0x30);
  let (rf, rf_act) = wk::list(cs.namespace(|| "rootOfTrust fields"), &m0, &rot_seq, &lp.map(|p| p.rot_fields.clone()).unwrap_or(vec![None; 4]), lp.map(|p| p.rot_count), W)?;
  equal(cs.namespace(|| "at least three fields"), &rf_act[2], &one());
  wk::expect_first(cs.namespace(|| "verifiedBootKey"), &rf[0], 0x04);
  let locked = wk::small_value(cs.namespace(|| "deviceLocked BOOLEAN"), &rf[1], 0x01);
  nonzero(cs.namespace(|| "deviceLocked TRUE"), &locked)?;
  let state = wk::small_value(cs.namespace(|| "verifiedBootState ENUMERATED"), &rf[2], 0x0a);
  equal(cs.namespace(|| "Verified"), &state, &Lc::zero());
  let purpose = wk::pick(cs.namespace(|| "purpose"), &hw, &hw_act, lp.map(|p| p.purpose), wk::TAG_PURPOSE)?;
  let pset = only_child(cs.namespace(|| "purpose SET"), &m0, &purpose.content, &purpose.end, lp.map(|p| p.purpose_set), W)?;
  wk::expect_first(cs.namespace(|| "purpose SET type"), &pset, 0x31);
  let (pi, pi_act) = wk::list(cs.namespace(|| "purposes"), &m0, &pset, &lp.map(|p| p.purpose_items.clone()).unwrap_or(vec![None; wk::MAX_PURPOSE]), lp.map(|p| p.purpose_count), W)?;
  let sign = OneHot::alloc(cs.namespace(|| "SIGN"), pi.len(), lp.map(|p| p.purpose_sign))?;
  let sel3 = sign.select(cs.namespace(|| "sign active"), &pi_act)?;
  equal(cs.namespace(|| "SIGN active"), &sel3, &one());
  let sf = sign.select(cs.namespace(|| "sign first"), &pi.iter().map(|n| n.first.clone()).collect::<Vec<_>>())?;
  let sl_ = sign.select(cs.namespace(|| "sign len"), &pi.iter().map(|n| n.len.clone()).collect::<Vec<_>>())?;
  let sv = sign.select(cs.namespace(|| "sign value"), &pi.iter().map(|n| n.b[2].clone()).collect::<Vec<_>>())?;
  let sh = sign.select(cs.namespace(|| "sign header length"), &pi.iter().map(|n| &n.content - &n.at).collect::<Vec<_>>())?;
  equal(cs.namespace(|| "SIGN short header"), &sh, &Lc::small(2));
  equal(cs.namespace(|| "SIGN INTEGER"), &sf, &Lc::small(0x02));
  equal(cs.namespace(|| "SIGN one byte"), &sl_, &Lc::small(1));
  equal(cs.namespace(|| "SIGN = 2"), &sv, &Lc::small(2));

  // --- cert [1] ---
  let (m1, digest1) = Message::open(cs.namespace(|| "tbs1"), cells, regions[2], w.map(|w| table::last_block(w.tbs1.len())))?;
  let (_, top1) = tbs_top(cs.namespace(|| "cert1 top"), &m1, cp.map(|p| p.top.as_slice()))?;
  let key1 = spki_key(cs.namespace(|| "key1"), &top1[6]);
  let validity = wk::fixed(cs.namespace(|| "validity"), &m1, &top1[4].content, Some(&top1[4].end), &[cp.map(|p| p.validity[0]), cp.map(|p| p.validity[1])], &[15, 15])?;
  let not_before = utc_time(cs.namespace(|| "notBefore"), &validity[0]);
  let not_after = utc_time(cs.namespace(|| "notAfter"), &validity[1]);
  // The session's window [start, end] overlaps cert [1]'s validity: notBefore ≤ end, start ≤ notAfter.
  let start = Lc::alloc(cs.namespace(|| "time start"), w.map(|w| t256::Scalar::from(w.now)))?;
  let end = Lc::alloc(cs.namespace(|| "time end"), w.map(|w| t256::Scalar::from(w.now_end)))?;
  range_check(cs.namespace(|| "notBefore ≤ window end"), &(&end - &not_before), 48)?;
  range_check(cs.namespace(|| "window start ≤ notAfter"), &(&not_after - &start), 48)?;

  // --- Signatures ---
  let key2 = Point::alloc(cs.namespace(|| "key2"), w.map(|w| &w.key2))?;
  let d1 = digest_bits(cs.namespace(|| "tbs1 digest bits"), &digest1)?;
  verify(cs.namespace(|| "sig1 under key2"), &d1, &key2, w.map(|w| &w.sig1))?;
  let d0 = digest_bits(cs.namespace(|| "tbs0 digest bits"), &digest0)?;
  verify(cs.namespace(|| "sig0 under key1"), &d0, &key1, w.map(|w| &w.sig0))?;
  verify(cs.namespace(|| "attStmt.sig under key0"), &auth_digest, &key0, w.map(|w| &w.sig_att))?;

  let facts = [cdh[0].clone(), cdh[1].clone(), key2.x, key2.y, start, end];
  facts.iter().enumerate().map(|(i, lc)| to_num(cs.namespace(|| format!("fact {i}")), lc)).collect()
}
