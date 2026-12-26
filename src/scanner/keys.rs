//! Private-key blocks in decoded text. A content hit whose match overlaps a block's BEGIN line
//! is labelled with what the file holds, and lowered to Red when every key in it is encrypted.

use std::fmt::Write as _;
use std::ops::Range;

use memchr::memmem;

use crate::core::{Finding, Triage};

const MAX_KEYS: usize = 16;
/// Bytes inspected per block.
const MAX_BLOCK: usize = 64 * 1024;
const PEM_BEGIN: &[u8] = b"-----BEGIN";
const PEM_END: &[u8] = b"-----END";
const PUTTY: &[u8] = b"PuTTY-User-Key-File-";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyKind {
    OpenSsh { alg: Option<String> },
    Pkcs1 { alg: &'static str },
    Pkcs8,
    Pkcs8Encrypted,
    Pgp,
    Putty { alg: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyInfo {
    pub kind: KeyKind,
    /// `None` when the block could not be parsed far enough to tell.
    pub encrypted: Option<bool>,
    /// The BEGIN header (PEM) or first line (PuTTY) in the text.
    pub begin: Range<usize>,
}

/// At most `MAX_KEYS`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KeyReport {
    pub keys: Vec<KeyInfo>,
}

#[must_use]
pub(crate) fn key_blocks(text: &str) -> KeyReport {
    let bytes = text.as_bytes();
    let mut pem = memmem::find_iter(bytes, PEM_BEGIN).peekable();
    let mut putty = memmem::find_iter(bytes, PUTTY).peekable();
    let mut keys = Vec::new();
    while keys.len() < MAX_KEYS {
        let key = match (pem.peek(), putty.peek()) {
            (None, None) => break,
            (Some(p), Some(q)) if q < p => putty.next().and_then(|at| putty_block(bytes, at)),
            (Some(_), _) => pem.next().and_then(|at| pem_block(bytes, at)),
            (None, Some(_)) => putty.next().and_then(|at| putty_block(bytes, at)),
        };
        keys.extend(key);
    }
    KeyReport { keys }
}

/// Labels `f` and judges its triage by every key in the file, when `matched` (the hit's text
/// span) overlaps a key's BEGIN line. A file whose keys are all unknown is left alone.
pub(crate) fn enrich(f: &mut Finding, matched: &Range<usize>, report: &KeyReport) {
    let keys = &report.keys;
    let overlaps = |b: &Range<usize>| matched.start < b.end && b.start < matched.end;
    if !keys.iter().any(|k| overlaps(&k.begin)) || keys.iter().all(|k| k.encrypted.is_none()) {
        return;
    }
    if keys.iter().all(|k| k.encrypted == Some(true)) {
        f.triage = f.triage.min(Triage::Red);
    }
    if let Some(ev) = f.evidence.as_mut() {
        let mut label = label(keys);
        label.push('\n');
        let shift = label.len();
        ev.context.insert_str(0, &label);
        ev.span = ev.span.take().map(|s| s.start + shift..s.end + shift);
    }
}

fn label(keys: &[KeyInfo]) -> String {
    if let [key] = keys {
        let state = match key.encrypted {
            Some(true) => "encrypted",
            Some(false) => "unencrypted",
            None => "encryption unknown",
        };
        return format!("[{} private key, {state}]", describe(&key.kind));
    }
    let plain = keys.iter().filter(|k| k.encrypted == Some(false)).count();
    let unknown = keys.iter().filter(|k| k.encrypted.is_none()).count();
    let mut out = format!("[{} private keys, {plain} unencrypted", keys.len());
    if unknown > 0 {
        let _ = write!(out, ", {unknown} unknown");
    }
    out.push(']');
    out
}

fn describe(kind: &KeyKind) -> String {
    let with = |name: &str, alg: &Option<String>| match alg {
        Some(alg) => format!("{name} {alg}"),
        None => name.to_owned(),
    };
    match kind {
        KeyKind::OpenSsh { alg } => with("OpenSSH", alg),
        KeyKind::Pkcs1 { alg } => format!("PKCS#1 {alg}"),
        KeyKind::Pkcs8 | KeyKind::Pkcs8Encrypted => "PKCS#8".to_owned(),
        KeyKind::Pgp => "PGP".to_owned(),
        KeyKind::Putty { alg } => with("PuTTY", alg),
    }
}

fn line_end(bytes: &[u8], from: usize) -> usize {
    memchr::memchr(b'\n', &bytes[from..]).map_or(bytes.len(), |i| from + i)
}

/// `at` is the offset of `-----BEGIN`.
fn pem_block(bytes: &[u8], at: usize) -> Option<KeyInfo> {
    let line = &bytes[at..line_end(bytes, at)];
    let rest = line.get(PEM_BEGIN.len()..)?;
    let label_start = rest.iter().position(|&b| b != b' ' && b != b'\t')?;
    if label_start == 0 {
        return None;
    }
    let label_rest = &rest[label_start..];
    let label_len = memmem::find(label_rest, b"-----")?;
    let header_end = at + PEM_BEGIN.len() + label_start + label_len + 5;
    let window = &bytes[header_end..bytes.len().min(header_end.saturating_add(MAX_BLOCK))];
    let body = &window[..memmem::find(window, PEM_END).unwrap_or(window.len())];
    let (kind, encrypted) = match &label_rest[..label_len] {
        b"OPENSSH PRIVATE KEY" => {
            let (alg, encrypted) = openssh(body);
            (KeyKind::OpenSsh { alg }, encrypted)
        }
        b"RSA PRIVATE KEY" => (
            KeyKind::Pkcs1 { alg: "RSA" },
            Some(proc_type_encrypted(body)),
        ),
        b"EC PRIVATE KEY" => (
            KeyKind::Pkcs1 { alg: "EC" },
            Some(proc_type_encrypted(body)),
        ),
        b"DSA PRIVATE KEY" => (
            KeyKind::Pkcs1 { alg: "DSA" },
            Some(proc_type_encrypted(body)),
        ),
        b"PRIVATE KEY" => (KeyKind::Pkcs8, Some(false)),
        b"ENCRYPTED PRIVATE KEY" => (KeyKind::Pkcs8Encrypted, Some(true)),
        b"PGP PRIVATE KEY BLOCK" => (KeyKind::Pgp, pgp_encrypted(body)),
        _ => return None,
    };
    Some(KeyInfo {
        kind,
        encrypted,
        begin: at..header_end,
    })
}

/// `at` is the offset of `PuTTY-User-Key-File-`.
fn putty_block(bytes: &[u8], at: usize) -> Option<KeyInfo> {
    let end = line_end(bytes, at);
    let line = trim_cr(&bytes[at..end]);
    let rest = line.get(PUTTY.len()..)?;
    if !rest.first()?.is_ascii_digit() {
        return None;
    }
    let alg = memchr::memchr(b':', rest).and_then(|i| token(rest[i + 1..].trim_ascii()));
    let window = &bytes[end..bytes.len().min(end.saturating_add(MAX_BLOCK))];
    let mut encrypted = None;
    for line in window.split(|&b| b == b'\n').skip(1).map(trim_cr) {
        if line.starts_with(b"Public-Lines:") || line.starts_with(PUTTY) {
            break;
        }
        if let Some(value) = line.strip_prefix(b"Encryption:") {
            encrypted = Some(value.trim_ascii() != b"none");
            break;
        }
    }
    Some(KeyInfo {
        kind: KeyKind::Putty { alg },
        encrypted,
        begin: at..end,
    })
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// An algorithm name as the file gives it.
fn token(raw: &[u8]) -> Option<String> {
    let ok = !raw.is_empty() && raw.len() <= 64 && raw.iter().all(u8::is_ascii_graphic);
    ok.then(|| String::from_utf8_lossy(raw).into_owned())
}

/// The `openssh-key-v1` header from the decodable base64 prefix: `(public key algorithm,
/// encrypted)`. Works on truncated blocks and with trailing text.
fn openssh(body: &[u8]) -> (Option<String>, Option<bool>) {
    let bin = b64_prefix(body);
    let Some(rest) = bin.strip_prefix(b"openssh-key-v1\0") else {
        return (None, None);
    };
    let mut r = Reader(rest);
    let Some(cipher) = r.string().and_then(token) else {
        return (None, None);
    };
    (openssh_alg(&mut r), Some(cipher != "none"))
}

/// kdfname, kdfoptions, nkeys, then the first public key blob's algorithm string (the blob
/// may be cut short).
fn openssh_alg(r: &mut Reader<'_>) -> Option<String> {
    r.string()?;
    r.string()?;
    if r.u32()? == 0 {
        return None;
    }
    let len = usize::try_from(r.u32()?).ok()?;
    let blob = r.0.get(..len).unwrap_or(r.0);
    Reader(blob).string().and_then(token)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, tail) = self.0.split_first_chunk::<4>()?;
        self.0 = tail;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        let (s, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(s)
    }
}

/// PKCS#1 encryption lives in the block's own RFC 1421 headers.
fn proc_type_encrypted(body: &[u8]) -> bool {
    for line in body.split(|&b| b == b'\n').map(<[u8]>::trim_ascii) {
        if line.is_empty() {
            continue;
        }
        let Some(colon) = memchr::memchr(b':', line) else {
            return false;
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"Proc-Type") {
            return value
                .split(|&b| b == b',')
                .nth(1)
                .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"ENCRYPTED"));
        }
    }
    false
}

fn pgp_encrypted(body: &[u8]) -> Option<bool> {
    let mut b64 = Vec::new();
    for line in body.split(|&b| b == b'\n').map(<[u8]>::trim_ascii) {
        if line.is_empty() || line.contains(&b':') {
            continue;
        }
        if line.starts_with(b"=") {
            break;
        }
        b64.extend_from_slice(line);
    }
    secret_key_is_encrypted(&b64_prefix(&b64))
}

/// Standard base64 up to the first byte that is neither base64 nor whitespace.
fn b64_prefix(input: &[u8]) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in input {
        if c.is_ascii_whitespace() {
            continue;
        }
        let Some(v) = val(c) else { break };
        buf = (buf << 6 | u32::from(v)) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

/// Whether the S2K-usage octet marks the first packet, a Secret-Key (tag 5) or Secret-Subkey (tag
/// 7), as encrypted. `None` when it is another packet or can't be confidently parsed.
fn secret_key_is_encrypted(b: &[u8]) -> Option<bool> {
    let mut pos = 0usize;
    let first = *b.first()?;
    pos += 1;
    if first & 0x80 == 0 {
        return None;
    }
    let new_format = first & 0x40 != 0;
    let tag = if new_format {
        first & 0x3F
    } else {
        (first >> 2) & 0x0F
    };
    if tag != 5 && tag != 7 {
        return None;
    }
    // Skip the length header — fields are read positionally.
    if new_format {
        let l0 = *b.get(pos)?;
        pos += 1;
        if l0 < 192 {
        } else if l0 < 224 {
            pos += 1;
        } else if l0 == 255 {
            pos += 4;
        } else {
            return None; // partial body length unsupported
        }
    } else {
        match first & 0x03 {
            0 => pos += 1,
            1 => pos += 2,
            2 => pos += 4,
            _ => return None, // indeterminate length
        }
    }
    if pos > b.len() {
        return None;
    }
    let version = *b.get(pos)?;
    pos += 1;
    if version != 3 && version != 4 {
        return None; // v3/v4 only; v5/v6 layout differs
    }
    pos += 4; // creation time
    if version == 3 {
        pos += 2; // validity period
    }
    let algo = *b.get(pos)?;
    pos += 1;
    skip_public_key_material(b, &mut pos, algo)?;
    Some(*b.get(pos)? != 0)
}

/// An MPI is a 2-octet bit length + ceil(bits/8) bytes.
fn skip_mpi(b: &[u8], pos: &mut usize) -> Option<()> {
    let bits = (usize::from(*b.get(*pos)?) << 8) | usize::from(*b.get(*pos + 1)?);
    *pos += 2 + bits.div_ceil(8);
    (*pos <= b.len()).then_some(())
}

/// A curve OID is a 1-octet length + OID bytes.
fn skip_ecc_oid(b: &[u8], pos: &mut usize) -> Option<()> {
    let len = usize::from(*b.get(*pos)?);
    if len == 0 || len == 0xFF {
        return None; // reserved
    }
    *pos += 1 + len;
    (*pos <= b.len()).then_some(())
}

fn skip_public_key_material(b: &[u8], pos: &mut usize, algo: u8) -> Option<()> {
    match algo {
        1..=3 => {
            // RSA: n, e
            skip_mpi(b, pos)?;
            skip_mpi(b, pos)?;
        }
        16 | 20 => {
            // ElGamal: p, g, y
            skip_mpi(b, pos)?;
            skip_mpi(b, pos)?;
            skip_mpi(b, pos)?;
        }
        17 => {
            // DSA: p, q, g, y
            skip_mpi(b, pos)?;
            skip_mpi(b, pos)?;
            skip_mpi(b, pos)?;
            skip_mpi(b, pos)?;
        }
        18 => {
            // ECDH: OID, point MPI, KDF params
            skip_ecc_oid(b, pos)?;
            skip_mpi(b, pos)?;
            let klen = usize::from(*b.get(*pos)?);
            *pos += 1 + klen;
            if *pos > b.len() {
                return None;
            }
        }
        19 | 22 => {
            // ECDSA / EdDSA: OID, point MPI
            skip_ecc_oid(b, pos)?;
            skip_mpi(b, pos)?;
        }
        _ => return None,
    }
    Some(())
}

#[cfg(test)]
pub(crate) mod tests;
