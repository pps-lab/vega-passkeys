//! Anchored DER walks over the signed certificates.
//!
//! KeyMint copies up to 128 caller-chosen bytes (the attestation challenge) into the signed leaf, so
//! a field found by matching bytes at a prover-chosen offset could be planted there
//! (`testdata/planted-challenge.json`). Here every field is reached by a chain of DER
//! elements that starts at byte 0 of the signed bytes: the prover supplies each element's offset,
//! the circuit reads its header, checks its tag, decodes its length, and requires the offset to be
//! the parent's content start (first child) or the previous sibling's end (next child), and the
//! last child to end where the parent ends. Lists of varying length (extensions, authorization
//! lists, packages) are walked over a fixed number of slots with monotone activity bits.
//!
//! Supported DER: tags of one to three bytes (tag numbers below 2^14), lengths in short form or
//! `81 xx` / `82 xx xx`. Anything else fails to prove (completeness, not soundness).

use bellpepper_core::{ConstraintSystem, SynthesisError, boolean::Boolean};
use ff::Field;
use vega_prover::provider::pt256::t256;

use crate::attestation::der;
use crate::vendor::bits::{alloc_bits, bits, pack};
use crate::vendor::lc::{Lc, equal, mul, product};
use crate::vendor::select::OneHot;
use crate::vendor::window::Message;

/// Bytes read at each element by default: enough for a three-byte tag and a three-byte length
/// plus two content bytes (a one-byte INTEGER or ENUMERATED value).
pub const W: usize = 8;

/// One DER element as the circuit sees it.
pub struct Node {
  pub at: Lc,
  pub b: Vec<Lc>,
  pub tag: Lc,
  pub first: Lc,
  pub len: Lc,
  pub content: Lc,
  pub end: Lc,
}

fn sc(v: u64) -> t256::Scalar {
  t256::Scalar::from(v)
}

/// Reads the element whose header starts at the private offset `at` (the caller ties `node.at`
/// to the expected position) and decodes its tag number and length.
pub fn node<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, m: &Message, at: Option<usize>, w: usize) -> Result<Node, SynthesisError> {
  assert!(w >= 6);
  let win = m.read(cs.namespace(|| "window"), at, w)?;
  let b = win.bytes;
  let byte_bits = |cs: &mut CS, i: usize, name: &str| -> Result<Vec<Boolean>, SynthesisError> { bits(cs.namespace(|| name.to_string()), &b[i], 8) };
  let b0 = byte_bits(&mut cs, 0, "b0 bits")?;
  let b1 = byte_bits(&mut cs, 1, "b1 bits")?;
  let b2 = byte_bits(&mut cs, 2, "b2 bits")?;

  // Tag: low five bits of b0 all ones means a multi-byte tag number in b1 (and b2).
  let low5 = pack(&b0[3..8]);
  let mut is31 = Lc::bit(&b0[3]);
  for (i, bit) in b0[4..8].iter().enumerate() {
    is31 = mul(cs.namespace(|| format!("is31 {i}")), &is31, &Lc::bit(bit))?;
  }
  let h1 = Lc::bit(&b1[0]);
  let s3 = mul(cs.namespace(|| "s3"), &is31, &h1)?;
  let s2 = &is31 - &s3;
  let s1 = Lc::constant(t256::Scalar::ONE) - &is31;
  // A three-byte tag ends in b2: its top bit is clear.
  product(cs.namespace(|| "tag ends at b2"), &s3, &Lc::bit(&b2[0]), &Lc::zero());
  let t1 = mul(cs.namespace(|| "tag s1"), &s1, &low5)?;
  let t2 = mul(cs.namespace(|| "tag s2"), &s2, &b[1])?;
  let long = (&b[1] - &Lc::small(128)).scale(sc(128)) + &b[2];
  let t3 = mul(cs.namespace(|| "tag s3"), &s3, &long)?;
  let tag = t1 + &t2 + &t3;
  let tag_len = s1.clone() + &s2.scale(sc(2)) + &s3.scale(sc(3));

  // The length bytes follow the tag.
  let pick = |cs: &mut CS, k: usize| -> Result<Lc, SynthesisError> {
    let a = mul(cs.namespace(|| format!("len byte {k} s1")), &s1, &b[1 + k])?;
    let c = mul(cs.namespace(|| format!("len byte {k} s2")), &s2, &b[2 + k])?;
    let d = mul(cs.namespace(|| format!("len byte {k} s3")), &s3, &b[3 + k])?;
    Ok(a + &c + &d)
  };
  let l0 = pick(&mut cs, 0)?;
  let l1 = pick(&mut cs, 1)?;
  let l2 = pick(&mut cs, 2)?;
  let l0b = bits(cs.namespace(|| "l0 bits"), &l0, 8)?;
  let msb = Lc::bit(&l0b[0]);
  let low7 = pack(&l0b[1..]);
  // Long form: only 81 and 82.
  let f2 = mul(cs.namespace(|| "f2"), &msb, &(&low7 - &Lc::small(1)))?;
  product(cs.namespace(|| "long form is 81 or 82"), &f2, &(&low7 - &Lc::small(2)), &Lc::zero());
  let f1 = &msb - &f2;
  let f0 = Lc::constant(t256::Scalar::ONE) - &msb;
  let a = mul(cs.namespace(|| "len short"), &f0, &l0)?;
  let c = mul(cs.namespace(|| "len 81"), &f1, &l1)?;
  let d = mul(cs.namespace(|| "len 82"), &f2, &(l1.scale(sc(256)) + &l2))?;
  let len = a + &c + &d;
  let len_len = Lc::constant(t256::Scalar::ONE) + &msb + &f2;
  let content = win.offset.clone() + &tag_len + &len_len;
  let end = content.clone() + &len;
  Ok(Node {
    at: win.offset,
    first: b[0].clone(),
    tag,
    len,
    content,
    end,
    b,
  })
}

/// The element's first byte is `byte` (class, constructed bit and, for low tag numbers, the tag).
pub fn expect_first<CS: ConstraintSystem<t256::Scalar>>(cs: CS, n: &Node, byte: u8) {
  equal(cs, &n.first, &Lc::small(byte as u64));
}

/// `a · (x − y) = 0`: x = y when the gate is on.
pub fn gated_equal<CS: ConstraintSystem<t256::Scalar>>(cs: CS, gate: &Lc, x: &Lc, y: &Lc) {
  product(cs, gate, &(x - y), &Lc::zero());
}

/// A fixed sequence of children: the first starts at `start`, each next one where the previous
/// ends, and the last ends at `end` if given.
pub fn fixed<CS: ConstraintSystem<t256::Scalar>>(
  mut cs: CS,
  m: &Message,
  start: &Lc,
  end: Option<&Lc>,
  ats: &[Option<usize>],
  widths: &[usize],
) -> Result<Vec<Node>, SynthesisError> {
  let mut out: Vec<Node> = Vec::with_capacity(ats.len());
  for (i, (&at, &w)) in ats.iter().zip(widths).enumerate() {
    let n = node(cs.namespace(|| format!("child {i}")), m, at, w)?;
    let expect = out.last().map(|p| p.end.clone()).unwrap_or_else(|| start.clone());
    equal(cs.namespace(|| format!("child {i} position")), &n.at, &expect);
    out.push(n);
  }
  if let (Some(end), Some(last)) = (end, out.last()) {
    equal(cs.namespace(|| "children fill the parent"), &last.end, end);
  }
  Ok(out)
}

/// A list of up to `slots.len()` children in `parent`, all of them: active slots come first, the
/// first starts at the parent's content, each next where the previous ends, and the last active
/// one ends at the parent's end (an empty list needs an empty parent). Inactive slots read at
/// offset 0 and are unconstrained. Returns the nodes and the activity bits.
pub fn list<CS: ConstraintSystem<t256::Scalar>>(
  mut cs: CS,
  m: &Message,
  parent: &Node,
  slots: &[Option<usize>],
  active: Option<usize>,
  w: usize,
) -> Result<(Vec<Node>, Vec<Lc>), SynthesisError> {
  let n = slots.len();
  let bits = alloc_bits(cs.namespace(|| "active"), active.map(|k| (0..n).map(|i| i < k).collect()), n)?;
  let act: Vec<Lc> = bits.iter().map(Lc::bit).collect();
  let mut nodes: Vec<Node> = Vec::with_capacity(n);
  for i in 0..n {
    let nd = node(cs.namespace(|| format!("slot {i}")), m, slots[i].or(active.map(|_| 0)), w)?;
    let expect = if i == 0 { parent.content.clone() } else { nodes[i - 1].end.clone() };
    gated_equal(cs.namespace(|| format!("slot {i} position")), &act[i], &nd.at, &expect);
    if i + 1 < n {
      // Monotone: a_{i+1} ≤ a_i.
      product(cs.namespace(|| format!("slot {i} monotone")), &act[i + 1], &(Lc::constant(t256::Scalar::ONE) - &act[i]), &Lc::zero());
    }
    nodes.push(nd);
  }
  // The last active slot ends at the parent's end: Σ (a_i − a_{i+1}) · (end_i − parent end) = 0.
  for i in 0..n {
    let next = if i + 1 < n { act[i + 1].clone() } else { Lc::zero() };
    let last = &act[i] - &next;
    gated_equal(cs.namespace(|| format!("slot {i} ends the list")), &last, &nodes[i].end, &parent.end);
  }
  // No active slot: the parent is empty.
  let none = Lc::constant(t256::Scalar::ONE) - &act[0];
  product(cs.namespace(|| "empty list"), &none, &parent.len, &Lc::zero());
  Ok((nodes, act))
}

/// The element in an active slot chosen by the prover: its content and end, after checking its
/// tag number is `tag`.
pub struct Picked {
  pub content: Lc,
  pub end: Lc,
}

pub fn pick<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, nodes: &[Node], act: &[Lc], index: Option<usize>, tag: u64) -> Result<Picked, SynthesisError> {
  let sel = OneHot::alloc(cs.namespace(|| "which"), nodes.len(), index)?;
  let a = sel.select(cs.namespace(|| "active"), act)?;
  equal(cs.namespace(|| "picked is active"), &a, &Lc::constant(t256::Scalar::ONE));
  let t = sel.select(cs.namespace(|| "tag"), &nodes.iter().map(|n| n.tag.clone()).collect::<Vec<_>>())?;
  equal(cs.namespace(|| "picked tag"), &t, &Lc::small(tag));
  let content = sel.select(cs.namespace(|| "content"), &nodes.iter().map(|n| n.content.clone()).collect::<Vec<_>>())?;
  let end = sel.select(cs.namespace(|| "end"), &nodes.iter().map(|n| n.end.clone()).collect::<Vec<_>>())?;
  Ok(Picked { content, end })
}

/// No active slot has tag number `tag`: a_i · (tag_i − tag) is invertible whenever a_i = 1.
pub fn absent<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, nodes: &[Node], act: &[Lc], tag: u64) -> Result<(), SynthesisError> {
  for (i, (n, a)) in nodes.iter().zip(act).enumerate() {
    let d = &n.tag - &Lc::small(tag);
    let inv = Lc::alloc(
      cs.namespace(|| format!("slot {i} inverse")),
      d.value.zip(a.value).map(|(d, a)| if a == t256::Scalar::ZERO { t256::Scalar::ZERO } else { d.invert().unwrap_or(t256::Scalar::ZERO) }),
    )?;
    let ad = mul(cs.namespace(|| format!("slot {i} gated difference")), a, &d)?;
    product(cs.namespace(|| format!("slot {i} not tag {tag}")), &ad, &inv, a);
  }
  Ok(())
}

/// All AuthorizationList items are context-specific and constructed (EXPLICIT tags): the top
/// three bits of the first byte are 101.
pub fn context_constructed<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, nodes: &[Node], act: &[Lc]) -> Result<(), SynthesisError> {
  for (i, (n, a)) in nodes.iter().zip(act).enumerate() {
    let top = bits(cs.namespace(|| format!("slot {i} first byte")), &n.first, 8)?;
    let cls = pack(&top[..3]);
    gated_equal(cs.namespace(|| format!("slot {i} class")), a, &cls, &Lc::small(0b101));
  }
  Ok(())
}

/// The element has a one-byte tag and a short-form length, so its content starts at byte 2 of
/// its window (fixed-position reads rely on this).
pub fn short_header<CS: ConstraintSystem<t256::Scalar>>(cs: CS, n: &Node) {
  equal(cs, &n.content, &(n.at.clone() + &Lc::small(2)));
}

/// A one-byte INTEGER or ENUMERATED child (`02 01 v` / `0a 01 v`) whose node is `n`: returns v.
pub fn small_value<CS: ConstraintSystem<t256::Scalar>>(mut cs: CS, n: &Node, first: u8) -> Lc {
  expect_first(cs.namespace(|| "type"), n, first);
  equal(cs.namespace(|| "one byte"), &n.len, &Lc::small(1));
  short_header(cs.namespace(|| "short header"), n);
  n.b[2].clone()
}

/// v ∈ {1, 2}: TrustedEnvironment or StrongBox.
pub fn hardware_level<CS: ConstraintSystem<t256::Scalar>>(cs: CS, v: &Lc) {
  product(cs, &(v - &Lc::small(1)), &(v - &Lc::small(2)), &Lc::zero());
}

// ---------------------------------------------------------------------------------------------
// Native plans: where each element sits, computed by the prover from the certificate.

/// Maximum list sizes of the walk.
pub const MAX_EXT: usize = 4;
pub const MAX_SW: usize = 8;
pub const MAX_HW: usize = 16;
pub const MAX_PURPOSE: usize = 3;
pub const MAX_PKG: usize = 2;

pub const TAG_PURPOSE: u64 = 1;
pub const TAG_NO_AUTH: u64 = 503;
pub const TAG_USER_AUTH: u64 = 504;
pub const TAG_ORIGIN: u64 = 702;
pub const TAG_ROOT_OF_TRUST: u64 = 704;
pub const TAG_APP_ID: u64 = 709;

fn tag_number(buf: &[u8], t: &der::Tlv) -> u64 {
  let b0 = buf[t.start];
  if b0 & 0x1f != 0x1f {
    return (b0 & 0x1f) as u64;
  }
  let mut n = 0u64;
  let mut i = t.start + 1;
  loop {
    n = (n << 7) | (buf[i] & 0x7f) as u64;
    if buf[i] & 0x80 == 0 {
      return n;
    }
    i += 1;
  }
}

fn kids(buf: &[u8], t: &der::Tlv) -> Result<Vec<der::Tlv>, String> {
  let inner = der::Tlv { tag: t.tag, start: t.start, value_start: t.value_start, end: t.end };
  der::children(buf, &inner)
}

fn slots(items: &[der::Tlv], max: usize, what: &str) -> Result<Vec<Option<usize>>, String> {
  if items.len() > max {
    return Err(format!("{what} has {} items, the circuit allows {max}", items.len()));
  }
  Ok((0..max).map(|i| items.get(i).map(|t| t.start)).collect())
}

/// Offsets of the TBSCertificate's eight top-level elements (version … extensions).
#[derive(Clone, Debug)]
pub struct TbsPlan {
  pub top: Vec<usize>,
  pub validity: [usize; 2],
}

pub fn tbs_plan(tbs: &[u8]) -> Result<(TbsPlan, Vec<der::Tlv>), String> {
  let root = der::read(tbs, 0)?;
  let top = kids(tbs, &root)?;
  if top.len() != 8 || tbs[top[0].start] != 0xa0 || tbs[top[7].start] != 0xa3 {
    return Err("TBSCertificate is not version, serial, signature, issuer, validity, subject, key, extensions".into());
  }
  let v = kids(tbs, &top[4])?;
  if v.len() != 2 {
    return Err("validity is not two times".into());
  }
  Ok((
    TbsPlan {
      top: top.iter().map(|t| t.start).collect(),
      validity: [v[0].start, v[1].start],
    },
    top,
  ))
}

/// Everything the leaf's walk visits.
#[derive(Clone, Debug)]
pub struct LeafPlan {
  pub tbs: TbsPlan,
  pub ext_seq: usize,
  pub ext: Vec<Option<usize>>,
  pub ext_count: usize,
  pub att: usize,
  pub oid: usize,
  pub octet: usize,
  pub kd: usize,
  pub kd_fields: Vec<usize>,
  pub sw: Vec<Option<usize>>,
  pub sw_count: usize,
  pub hw: Vec<Option<usize>>,
  pub hw_count: usize,
  pub origin: usize,
  pub origin_value: usize,
  pub user_auth: usize,
  pub user_auth_value: usize,
  pub rot: usize,
  pub rot_seq: usize,
  pub rot_fields: Vec<Option<usize>>,
  pub rot_count: usize,
  pub purpose: usize,
  pub purpose_set: usize,
  pub purpose_items: Vec<Option<usize>>,
  pub purpose_count: usize,
  pub purpose_sign: usize,
  pub app: usize,
  pub app_octet: usize,
  pub app_seq: usize,
  pub app_sets: [usize; 2],
  pub pkgs: Vec<Option<usize>>,
  pub pkg_count: usize,
  pub pkg_fields: Vec<[usize; 2]>,
  pub gms: usize,
  pub digest: usize,
}

const ATTEST_OID_BODY: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11];

pub fn leaf_plan(tbs: &[u8]) -> Result<LeafPlan, String> {
  let (plan, top) = tbs_plan(tbs)?;
  let seq = der::read(tbs, top[7].value_start)?;
  let exts = kids(tbs, &seq)?;
  let ext_slots = slots(&exts, MAX_EXT, "extensions")?;
  let att = exts
    .iter()
    .position(|e| kids(tbs, e).ok().and_then(|k| k.first().map(|o| tbs[o.value_start..o.end] == ATTEST_OID_BODY)).unwrap_or(false))
    .ok_or("no attestation extension")?;
  let parts = kids(tbs, &exts[att])?;
  if parts.len() != 2 {
    return Err("attestation extension is not OID, OCTET STRING".into());
  }
  let kd = der::read(tbs, parts[1].value_start)?;
  let f = kids(tbs, &kd)?;
  if f.len() != 8 {
    return Err("KeyDescription does not have eight fields".into());
  }
  let sw = kids(tbs, &f[6])?;
  let hw = kids(tbs, &f[7])?;
  let find = |items: &[der::Tlv], tag: u64, what: &str| -> Result<usize, String> {
    items.iter().position(|t| tag_number(tbs, t) == tag).ok_or_else(|| format!("{what} not found"))
  };
  let origin = find(&hw, TAG_ORIGIN, "hardware-enforced origin")?;
  let user_auth = find(&hw, TAG_USER_AUTH, "hardware-enforced userAuthType")?;
  let rot = find(&hw, TAG_ROOT_OF_TRUST, "hardware-enforced rootOfTrust")?;
  let purpose = find(&hw, TAG_PURPOSE, "hardware-enforced purpose")?;
  let app = find(&sw, TAG_APP_ID, "attestationApplicationId")?;
  let inner = |t: &der::Tlv| der::read(tbs, t.value_start);
  let rot_seq = der::read(tbs, inner(&hw[rot])?.start)?;
  let rot_fields = kids(tbs, &rot_seq)?;
  if !(3..=4).contains(&rot_fields.len()) {
    return Err("rootOfTrust does not have 3 or 4 fields".into());
  }
  let purpose_set = inner(&hw[purpose])?;
  let purpose_items = kids(tbs, &purpose_set)?;
  let purpose_sign = purpose_items
    .iter()
    .position(|t| t.end - t.value_start == 1 && tbs[t.value_start] == 2)
    .ok_or("purpose does not include SIGN")?;
  let app_octet = inner(&sw[app])?;
  let app_seq = der::read(tbs, app_octet.value_start)?;
  let sets = kids(tbs, &app_seq)?;
  if sets.len() != 2 {
    return Err("attestationApplicationId is not packages, digests".into());
  }
  let pkgs = kids(tbs, &sets[0])?;
  let pkg_fields = pkgs
    .iter()
    .map(|p| {
      let k = kids(tbs, p)?;
      if k.len() != 2 {
        return Err("package info is not name, version".to_string());
      }
      Ok([k[0].start, k[1].start])
    })
    .collect::<Result<Vec<_>, String>>()?;
  let gms = pkgs
    .iter()
    .position(|p| kids(tbs, p).map(|k| &tbs[k[0].value_start..k[0].end] == b"com.google.android.gms").unwrap_or(false))
    .ok_or("attestationApplicationId does not list com.google.android.gms")?;
  let digests = kids(tbs, &sets[1])?;
  if digests.len() != 1 {
    return Err(format!("attestationApplicationId has {} signing digests, expected 1", digests.len()));
  }
  let mut pkg_fields_padded = pkg_fields.clone();
  pkg_fields_padded.resize(MAX_PKG, [0, 0]);
  if pkgs.len() > MAX_PKG {
    return Err("too many packages".into());
  }
  Ok(LeafPlan {
    tbs: plan,
    ext_seq: seq.start,
    ext: ext_slots,
    ext_count: exts.len(),
    att,
    oid: parts[0].start,
    octet: parts[1].start,
    kd: kd.start,
    kd_fields: f.iter().map(|t| t.start).collect(),
    sw: slots(&sw, MAX_SW, "softwareEnforced")?,
    sw_count: sw.len(),
    hw: slots(&hw, MAX_HW, "hardwareEnforced")?,
    hw_count: hw.len(),
    origin,
    origin_value: inner(&hw[origin])?.start,
    user_auth,
    user_auth_value: inner(&hw[user_auth])?.start,
    rot,
    rot_seq: rot_seq.start,
    rot_fields: (0..4).map(|i| rot_fields.get(i).map(|t| t.start)).collect(),
    rot_count: rot_fields.len(),
    purpose,
    purpose_set: purpose_set.start,
    purpose_items: slots(&purpose_items, MAX_PURPOSE, "purpose")?,
    purpose_count: purpose_items.len(),
    purpose_sign,
    app,
    app_octet: app_octet.start,
    app_seq: app_seq.start,
    app_sets: [sets[0].start, sets[1].start],
    pkgs: slots(&pkgs, MAX_PKG, "packages")?,
    pkg_count: pkgs.len(),
    pkg_fields: pkg_fields_padded,
    gms,
    digest: digests[0].start,
  })
}

/// Seconds since the Unix epoch → YYYYMMDDHHMMSS (UTC).
pub fn time_number(unix: u64) -> u64 {
  let days = (unix / 86_400) as i64;
  let s = unix % 86_400;
  // Civil from days (H. Hinnant).
  let z = days + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
  (y as u64) * 10_000_000_000 + (m as u64) * 100_000_000 + (d as u64) * 1_000_000 + (s / 3600) * 10_000 + (s / 60 % 60) * 100 + s % 60
}

/// UTCTime `YYMMDDHHMMSSZ` → the number YYYYMMDDHHMMSS (years 2000–2049).
pub fn utc_number(digits: &[u8]) -> u64 {
  let mut v = 0u64;
  for &d in digits {
    v = v * 10 + (d - b'0') as u64;
  }
  20_000_000_000_000 + v
}
