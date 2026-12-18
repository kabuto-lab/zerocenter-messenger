//! ClientHello fingerprint fields: JA3 string and JA4 (FoxIO specification).
//! Offline parser for captured loopback bytes; nothing secret is retained.
#![allow(dead_code)] // Shared by several test binaries; each uses a part.
use sha2::{Digest, Sha256};

/// Public fields of one ClientHello, in wire order and including GREASE.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub session_id_len: usize,
    pub ciphers: Vec<u16>,
    /// `(type, body length)`.
    pub extensions: Vec<(u16, usize)>,
    pub versions: Vec<u16>,
    pub groups: Vec<u16>,
    pub key_shares: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub signature_algorithms: Vec<u16>,
    pub alpn: Vec<String>,
    pub sni: bool,
}

/// RFC 8701 reserved values: 0x0a0a, 0x1a1a, ..., 0xfafa.
pub fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.0.len() < n {
            return Err("truncated ClientHello field");
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<usize, &'static str> {
        Ok(self.take(1)?[0] as usize)
    }
    fn word(&mut self) -> Result<u16, &'static str> {
        let raw = self.take(2)?;
        Ok(u16::from_be_bytes([raw[0], raw[1]]))
    }
    fn vec8(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.byte()?;
        self.take(n)
    }
    fn vec16(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.word()? as usize;
        self.take(n)
    }
}

fn words(raw: &[u8]) -> Result<Vec<u16>, &'static str> {
    if raw.len() % 2 != 0 {
        return Err("odd u16 vector");
    }
    Ok(raw
        .chunks_exact(2)
        .map(|w| u16::from_be_bytes([w[0], w[1]]))
        .collect())
}

impl ClientHello {
    /// `message` is the handshake message: type 1, 24-bit length, body.
    pub fn parse(message: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader(message);
        if r.byte()? != 1 {
            return Err("not a ClientHello");
        }
        let length = r.take(3)?;
        let length = u32::from_be_bytes([0, length[0], length[1], length[2]]) as usize;
        if length != r.0.len() {
            return Err("ClientHello length mismatch");
        }
        let mut hello = Self {
            legacy_version: r.word()?,
            ..Default::default()
        };
        r.take(32)?;
        hello.session_id_len = r.vec8()?.len();
        hello.ciphers = words(r.vec16()?)?;
        r.vec8()?;
        let mut extensions = Reader(r.vec16()?);
        if !r.0.is_empty() {
            return Err("trailing ClientHello bytes");
        }
        while !extensions.0.is_empty() {
            let kind = extensions.word()?;
            let body = extensions.vec16()?;
            hello.extensions.push((kind, body.len()));
            let mut body = Reader(body);
            match kind {
                0 => hello.sni = true,
                10 => hello.groups = words(body.vec16()?)?,
                11 => hello.point_formats = body.vec8()?.to_vec(),
                13 => hello.signature_algorithms = words(body.vec16()?)?,
                16 => {
                    let mut names = Reader(body.vec16()?);
                    while !names.0.is_empty() {
                        hello
                            .alpn
                            .push(String::from_utf8_lossy(names.vec8()?).into_owned());
                    }
                }
                43 => hello.versions = words(body.vec8()?)?,
                51 => {
                    let mut shares = Reader(body.vec16()?);
                    while !shares.0.is_empty() {
                        hello.key_shares.push(shares.word()?);
                        shares.vec16()?;
                    }
                }
                _ => {}
            }
        }
        Ok(hello)
    }

    pub fn extension_types(&self) -> Vec<u16> {
        self.extensions.iter().map(|(kind, _)| *kind).collect()
    }

    pub fn ja4(&self) -> String {
        let real = |values: &[u16]| -> Vec<u16> {
            values.iter().copied().filter(|v| !is_grease(*v)).collect()
        };
        let hex = |values: &[u16]| {
            let text: Vec<_> = values.iter().map(|v| format!("{v:04x}")).collect();
            text.join(",")
        };
        let hash = |text: String| hex::encode(Sha256::digest(text))[..12].to_owned();
        let version = match real(&self.versions).into_iter().max() {
            Some(0x0304) => "13",
            Some(0x0303) => "12",
            None if self.legacy_version == 0x0303 => "12",
            _ => "00",
        };
        let mut ciphers = real(&self.ciphers);
        let mut extensions = real(&self.extension_types());
        let alpn = match self.alpn.first() {
            Some(name) if !name.is_empty() => {
                let bytes = name.as_bytes();
                format!("{}{}", bytes[0] as char, bytes[bytes.len() - 1] as char)
            }
            _ => "00".into(),
        };
        let head = format!(
            "t{version}{}{:02}{:02}{alpn}",
            if self.sni { 'd' } else { 'i' },
            ciphers.len().min(99),
            extensions.len().min(99),
        );
        ciphers.sort_unstable();
        extensions.retain(|kind| *kind != 0 && *kind != 16);
        extensions.sort_unstable();
        let tail = format!(
            "{}_{}",
            hex(&extensions),
            hex(&real(&self.signature_algorithms))
        );
        format!("{head}_{}_{}", hash(hex(&ciphers)), hash(tail))
    }

    /// JA3 input (its MD5 is the JA3 hash; `summarize-measurements.py` computes it).
    pub fn ja3_string(&self) -> String {
        let list = |values: &[u16]| {
            let text: Vec<_> = values
                .iter()
                .filter(|v| !is_grease(**v))
                .map(u16::to_string)
                .collect();
            text.join("-")
        };
        let formats: Vec<_> = self.point_formats.iter().map(u8::to_string).collect();
        format!(
            "{},{},{},{},{}",
            self.legacy_version,
            list(&self.ciphers),
            list(&self.extension_types()),
            list(&self.groups),
            formats.join("-")
        )
    }
}
