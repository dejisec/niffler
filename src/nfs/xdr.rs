//! Bounded XDR (RFC 4506) decoding over a received record, and argument encoding.

use super::error::{NfsError, NfsResult};

fn short(what: &str) -> NfsError {
    NfsError::Protocol(format!("XDR: truncated {what}"))
}

const fn padded(n: usize) -> usize {
    n.next_multiple_of(4)
}

/// Every length is checked against both its protocol maximum and the bytes left, so a
/// hostile length never drives an allocation.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub(crate) const fn position(&self) -> usize {
        self.pos
    }

    fn take(&mut self, n: usize, what: &str) -> NfsResult<&'a [u8]> {
        if n > self.remaining() {
            return Err(short(what));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub(crate) fn u32(&mut self) -> NfsResult<u32> {
        let b = self.take(4, "u32")?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u64(&mut self) -> NfsResult<u64> {
        Ok((u64::from(self.u32()?) << 32) | u64::from(self.u32()?))
    }

    pub(crate) fn bool(&mut self) -> NfsResult<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            n => Err(NfsError::Protocol(format!("XDR: bool value {n}"))),
        }
    }

    /// `n` bytes plus their padding.
    pub(crate) fn fixed(&mut self, n: usize) -> NfsResult<&'a [u8]> {
        if padded(n) > self.remaining() {
            return Err(short("fixed opaque"));
        }
        let out = self.take(n, "fixed opaque")?;
        self.pos += padded(n) - n;
        Ok(out)
    }

    pub(crate) fn opaque(&mut self, max: usize) -> NfsResult<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(NfsError::Protocol(format!(
                "XDR: opaque of {len} bytes exceeds {max}"
            )));
        }
        self.fixed(len)
    }
}

#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn bool(&mut self, v: bool) -> &mut Self {
        self.u32(u32::from(v))
    }

    /// Fixed-length opaque data (no length word), padded.
    pub(crate) fn fixed(&mut self, data: &[u8]) -> &mut Self {
        self.0.extend_from_slice(data);
        self.0.resize(padded(self.0.len()), 0);
        self
    }

    /// Callers cap `data` at its protocol maximum, which is far below `u32::MAX`.
    pub(crate) fn opaque(&mut self, data: &[u8]) -> &mut Self {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        self.u32(len);
        self.0.extend_from_slice(data);
        self.0.resize(padded(self.0.len()), 0);
        self
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hostile_length_or_value_is_an_error() {
        type Read = fn(&mut Reader<'_>) -> NfsResult<()>;
        let opaque: Read = |r| r.opaque(8).map(drop);
        let unlimited: Read = |r| r.opaque(usize::MAX).map(drop);
        let u32: Read = |r| r.u32().map(drop);
        let u64: Read = |r| r.u64().map(drop);
        let bool: Read = |r| r.bool().map(drop);
        let fixed: Read = |r| r.fixed(8).map(drop);
        let rows: [(&[u8], Read, &str); 10] = [
            (&[], u32, "truncated u32"),
            (&[0; 3], u32, "truncated u32"),
            (&[0; 7], u64, "truncated u32"),
            (&[0; 3], bool, "truncated u32"),
            (&[0, 0, 0, 2], bool, "bool value 2"),
            (&[0; 7], fixed, "truncated fixed opaque"),
            (&[0, 0, 0, 9, 1], opaque, "opaque of 9 bytes exceeds 8"),
            (&[0, 0, 0, 8, 1, 2, 3], opaque, "truncated fixed opaque"),
            // One byte of data whose padding is missing.
            (&[0, 0, 0, 1, 7], opaque, "truncated fixed opaque"),
            (&[0xff; 8], unlimited, "truncated fixed opaque"),
        ];
        for (bytes, read, why) in rows {
            assert_eq!(
                read(&mut Reader::new(bytes)),
                Err(NfsError::Protocol(format!("XDR: {why}"))),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn values_of_every_padding_read_back_and_stay_aligned() {
        for len in 0..=8 {
            let data = vec![0xab; len];
            let mut w = Writer::new();
            w.opaque(&data).fixed(&data).bool(true).bool(false);
            w.u64(0x1_0000_0002);
            let buf = w.into_bytes();
            assert_eq!(buf.len() % 4, 0, "{len}");
            let mut r = Reader::new(&buf);
            assert_eq!(r.opaque(len).unwrap(), data, "{len}");
            assert_eq!(r.fixed(len).unwrap(), data, "{len}");
            assert!(r.bool().unwrap() && !r.bool().unwrap(), "{len}");
            assert_eq!(r.u64().unwrap(), 0x1_0000_0002, "{len}");
            assert_eq!(r.remaining(), 0, "{len}");
        }
    }
}
