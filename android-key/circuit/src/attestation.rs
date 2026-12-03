//! Parsing a WebAuthn `android-key` attestation into the values the circuits need.
//!
//! Minimal CBOR and DER readers (enough for attestationObject and X.509), so the same code runs
//! natively and in the browser. Nothing here is trusted by the verifier; the circuit checks what
//! it relies on.

use sha2::{Digest, Sha256};

/// The DER prefix of a P-256 SubjectPublicKeyInfo, up to the uncompressed point's 0x04.
pub const P256_SPKI_PREFIX: [u8; 27] = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
  0x03, 0x42, 0x00, 0x04,
];

#[derive(Clone, Debug)]
pub struct Attestation {
  pub client_data_json: Vec<u8>,
  pub auth_data: Vec<u8>,
  /// attStmt.sig as (r, s), 32 bytes each.
  pub sig: ([u8; 32], [u8; 32]),
  /// attStmt.x5c, leaf first.
  pub x5c: Vec<Vec<u8>>,
}

impl Attestation {
  pub fn client_data_hash(&self) -> [u8; 32] {
    Sha256::digest(&self.client_data_json).into()
  }

  /// authenticatorData || SHA-256(clientDataJSON): the message attStmt.sig signs.
  pub fn signed_message(&self) -> Vec<u8> {
    [&self.auth_data[..], &self.client_data_hash()].concat()
  }

  pub fn parse(attestation_object: &[u8], client_data_json: &[u8]) -> Result<Self, String> {
    let (obj, _) = cbor::read(attestation_object, 0)?;
    let fmt = obj.get("fmt").and_then(|v| v.text()).ok_or("no fmt")?;
    if fmt != "android-key" {
      return Err(format!("attestation format is {fmt}, not android-key"));
    }
    let auth_data = obj.get("authData").and_then(|v| v.bytes()).ok_or("no authData")?.to_vec();
    let stmt = obj.get("attStmt").ok_or("no attStmt")?;
    let alg = stmt.get("alg").and_then(|v| v.int()).ok_or("no alg")?;
    if alg != -7 {
      return Err(format!("attStmt.alg is {alg}, not ES256"));
    }
    let sig = der::ecdsa_signature(stmt.get("sig").and_then(|v| v.bytes()).ok_or("no sig")?)?;
    let x5c = match stmt.get("x5c") {
      Some(cbor::Value::Array(items)) => items.iter().map(|c| c.bytes().map(<[u8]>::to_vec).ok_or("x5c entry")).collect::<Result<Vec<_>, _>>()?,
      _ => return Err("no x5c".into()),
    };
    if x5c.len() < 3 {
      return Err(format!("x5c has {} certificates, need at least 3", x5c.len()));
    }
    Ok(Attestation {
      client_data_json: client_data_json.to_vec(),
      auth_data,
      sig,
      x5c,
    })
  }
}

/// The parts of a certificate the circuits use.
#[derive(Clone, Debug)]
pub struct Cert {
  pub tbs: Vec<u8>,
  pub sig: ([u8; 32], [u8; 32]),
  /// The SubjectPublicKeyInfo's key (x, y) if it is P-256.
  pub key: Option<([u8; 32], [u8; 32])>,
}

impl Cert {
  pub fn parse(cert: &[u8]) -> Result<Self, String> {
    let outer = der::read(cert, 0)?;
    let tbs_t = der::read(cert, outer.value_start)?;
    let alg_t = der::read(cert, tbs_t.end)?;
    let sig_t = der::read(cert, alg_t.end)?;
    if sig_t.tag != 0x03 || cert.get(sig_t.value_start) != Some(&0) {
      return Err("signature is not a BIT STRING".into());
    }
    // Certificates signed with P-384 (cert [2] and up) have 48-byte integers; only certs [0] and
    // [1] need their signature here.
    let sig = der::ecdsa_signature(&cert[sig_t.value_start + 1..sig_t.end]).unwrap_or(([0; 32], [0; 32]));
    let tbs = cert[tbs_t.start..tbs_t.end].to_vec();
    let t = der::read(&tbs, 0)?;
    let mut fields = der::children(&tbs, &t)?;
    if fields.first().map(|f| f.tag) == Some(0xa0) {
      fields.remove(0);
    }
    let spki = fields.get(5).ok_or("no SubjectPublicKeyInfo")?;
    let spki_bytes = &tbs[spki.start..spki.end];
    let key = (spki_bytes.len() == P256_SPKI_PREFIX.len() + 64 && spki_bytes.starts_with(&P256_SPKI_PREFIX)).then(|| {
      let xy = &spki_bytes[P256_SPKI_PREFIX.len()..];
      (xy[..32].try_into().unwrap(), xy[32..].try_into().unwrap())
    });
    Ok(Cert {
      tbs,
      sig,
      key,
    })
  }
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
  haystack.windows(needle.len()).position(|w| w == needle)
}

pub mod der {
  #[derive(Clone, Copy, Debug)]
  pub struct Tlv {
    pub tag: u8,
    pub start: usize,
    pub value_start: usize,
    pub end: usize,
  }

  pub fn read(buf: &[u8], at: usize) -> Result<Tlv, String> {
    let get = |i: usize| buf.get(i).copied().ok_or_else(|| format!("DER cut at {i}"));
    let tag = get(at)?;
    let mut off = at + 1;
    if tag & 0x1f == 0x1f {
      while get(off)? & 0x80 != 0 {
        off += 1;
      }
      off += 1;
    }
    let l0 = get(off)?;
    off += 1;
    let len = if l0 < 0x80 {
      l0 as usize
    } else {
      let n = (l0 & 0x7f) as usize;
      if n == 0 || n > 3 {
        return Err("unsupported DER length".into());
      }
      let mut len = 0usize;
      for _ in 0..n {
        len = (len << 8) | get(off)? as usize;
        off += 1;
      }
      len
    };
    let end = off + len;
    if end > buf.len() {
      return Err("DER overruns buffer".into());
    }
    Ok(Tlv { tag, start: at, value_start: off, end })
  }

  pub fn children(buf: &[u8], parent: &Tlv) -> Result<Vec<Tlv>, String> {
    let mut out = Vec::new();
    let mut off = parent.value_start;
    while off < parent.end {
      let t = read(buf, off)?;
      off = t.end;
      out.push(t);
    }
    Ok(out)
  }

  fn int32(bytes: &[u8]) -> Result<[u8; 32], String> {
    let b = match bytes {
      [0, rest @ ..] if bytes.len() == 33 => rest,
      _ => bytes,
    };
    if b.len() > 32 {
      return Err("integer longer than 32 bytes".into());
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(b);
    Ok(out)
  }

  /// DER `SEQUENCE { r INTEGER, s INTEGER }`.
  pub fn ecdsa_signature(sig: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let seq = read(sig, 0)?;
    let parts = children(sig, &seq)?;
    if parts.len() != 2 {
      return Err("ECDSA signature is not two integers".into());
    }
    Ok((int32(&sig[parts[0].value_start..parts[0].end])?, int32(&sig[parts[1].value_start..parts[1].end])?))
  }
}

pub mod cbor {
  #[derive(Clone, Debug)]
  pub enum Value {
    Uint(u64),
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Other,
  }

  impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
      match self {
        Value::Map(entries) => entries.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == key)).map(|(_, v)| v),
        _ => None,
      }
    }
    pub fn text(&self) -> Option<&str> {
      if let Value::Text(t) = self { Some(t) } else { None }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
      if let Value::Bytes(b) = self { Some(b) } else { None }
    }
    pub fn int(&self) -> Option<i64> {
      match self {
        Value::Uint(u) => Some(*u as i64),
        Value::Neg(n) => Some(-1 - *n as i64),
        _ => None,
      }
    }
  }

  pub fn read(buf: &[u8], at: usize) -> Result<(Value, usize), String> {
    let get = |i: usize| buf.get(i).copied().ok_or_else(|| format!("CBOR cut at {i}"));
    let head = get(at)?;
    let (major, info) = (head >> 5, head & 0x1f);
    let mut off = at + 1;
    let arg = match info {
      0..24 => info as u64,
      24..=27 => {
        let n = 1usize << (info - 24);
        let mut v = 0u64;
        for _ in 0..n {
          v = (v << 8) | get(off)? as u64;
          off += 1;
        }
        v
      }
      _ => return Err("indefinite or reserved CBOR length".into()),
    };
    match major {
      0 => Ok((Value::Uint(arg), off)),
      1 => Ok((Value::Neg(arg), off)),
      2 | 3 => {
        let end = off + arg as usize;
        let b = buf.get(off..end).ok_or("CBOR string overruns")?.to_vec();
        let v = if major == 2 { Value::Bytes(b) } else { Value::Text(String::from_utf8(b).map_err(|e| e.to_string())?) };
        Ok((v, end))
      }
      4 => {
        let mut items = Vec::new();
        for _ in 0..arg {
          let (v, next) = read(buf, off)?;
          items.push(v);
          off = next;
        }
        Ok((Value::Array(items), off))
      }
      5 => {
        let mut entries = Vec::new();
        for _ in 0..arg {
          let (k, next) = read(buf, off)?;
          let (v, next) = read(buf, next)?;
          entries.push((k, v));
          off = next;
        }
        Ok((Value::Map(entries), off))
      }
      6 => read(buf, off),
      _ => Ok((Value::Other, off)),
    }
  }
}
