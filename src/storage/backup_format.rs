//! Container of a profile backup: password, header, encrypted chunks, records.
//! Layout and reasons: plans/RELEASE_100/reports/R1_ADR.md section 3.
//!
//! ```text
//! header = "ME55BKP\0" | version u16 | m_kib u32 | passes u32 | lanes u32 | salt[32]
//! key    = HKDF-SHA256(Argon2id(password, salt), info = DOMAIN | header)
//! chunk  = ChaCha20-Poly1305(key, nonce = last u8 | 0,0,0 | index u64, 64 KiB)
//! record = kind u8 | length u32 | body          (across chunk borders)
//! ```
//! All integers are big-endian.
use super::{fail, Outcome};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use rusqlite::types::Value;
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ME55BKP\0";
const VERSION: u16 = 1;
const DOMAIN: &[u8] = b"ME55-backup-file-v1";
const HEADER: usize = 8 + 2 + 12 + 32;
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// The largest record is a history row or one frame of a recording.
const MAX_RECORD: usize = 4 * 1024 * 1024;
pub const MIN_PASSWORD_CHARS: usize = 10;

pub(super) type FileKey = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Cost {
    pub m_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}
/// RFC 9106, second recommended option, with one lane: we compute lanes one
/// after another anyway.
pub(super) const COST: Cost = Cost {
    m_kib: 64 * 1024,
    passes: 3,
    lanes: 1,
};

impl Cost {
    /// A stranger's file must not make us allocate gigabytes.
    fn acceptable(&self) -> bool {
        (1..=4).contains(&self.lanes)
            && (1..=10).contains(&self.passes)
            && (8 * self.lanes..=256 * 1024).contains(&self.m_kib)
    }
}

fn derive(password: &str, header: &[u8; HEADER], cost: Cost) -> Outcome<FileKey> {
    let params = argon2::Params::new(cost.m_kib, cost.passes, cost.lanes, Some(32))
        .map_err(|e| fail("backup_damaged", format!("Argon2 parameters: {e}")))?;
    let mut master = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &header[HEADER - 32..], &mut *master)
        .map_err(|e| fail("backup_failed", format!("Argon2: {e}")))?;
    let mut key = FileKey::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, &*master)
        .expand(&[DOMAIN, header].concat(), &mut *key)
        .expect("32 bytes is a valid HKDF length");
    Ok(key)
}

fn nonce(last: bool, index: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = u8::from(last);
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    bytes.into()
}

pub(super) struct Writer<W: Write> {
    out: W,
    cipher: ChaCha20Poly1305,
    pending: Zeroizing<Vec<u8>>,
    index: u64,
}

impl<W: Write> Writer<W> {
    /// Returns the key too, so that the finished file can be checked without
    /// deriving it again.
    pub(super) fn create(mut out: W, password: &str, cost: Cost) -> Outcome<(Self, FileKey)> {
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(MAGIC);
        header[8..10].copy_from_slice(&VERSION.to_be_bytes());
        header[10..14].copy_from_slice(&cost.m_kib.to_be_bytes());
        header[14..18].copy_from_slice(&cost.passes.to_be_bytes());
        header[18..22].copy_from_slice(&cost.lanes.to_be_bytes());
        OsRng.fill_bytes(&mut header[22..]);
        let key = derive(password, &header, cost)?;
        out.write_all(&header)?;
        let writer = Self {
            out,
            cipher: ChaCha20Poly1305::new(Key::from_slice(&key[..])),
            pending: Zeroizing::new(Vec::with_capacity(2 * CHUNK)),
            index: 0,
        };
        Ok((writer, key))
    }

    pub(super) fn record(&mut self, kind: u8, body: &[u8]) -> Outcome<()> {
        if body.len() > MAX_RECORD {
            return Err(fail("backup_failed", format!("record {kind} is too large")));
        }
        self.pending.push(kind);
        self.pending
            .extend_from_slice(&(body.len() as u32).to_be_bytes());
        self.pending.extend_from_slice(body);
        // Strictly more than a chunk: something always remains for the last one.
        while self.pending.len() > CHUNK {
            let mut chunk = Zeroizing::new(self.pending[..CHUNK].to_vec());
            self.pending.drain(..CHUNK);
            self.chunk(&mut chunk, false)?;
        }
        Ok(())
    }

    fn chunk(&mut self, data: &mut [u8], last: bool) -> Outcome<()> {
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce(last, self.index), &[], data)
            .map_err(|_| fail("backup_failed", "chunk encryption"))?;
        self.out.write_all(data)?;
        self.out.write_all(&tag)?;
        self.index += 1;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Outcome<W> {
        let mut rest = std::mem::take(&mut *self.pending);
        self.chunk(&mut rest, true)?;
        Ok(self.out)
    }
}

pub(super) struct Reader<R: Read> {
    input: R,
    cipher: ChaCha20Poly1305,
    /// The chunk after the current one, read ahead to recognise the last.
    ahead: Vec<u8>,
    open: Zeroizing<Vec<u8>>,
    at: usize,
    index: u64,
    done: bool,
}

fn read_chunk(input: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut chunk = Vec::with_capacity(CHUNK + TAG);
    input.take((CHUNK + TAG) as u64).read_to_end(&mut chunk)?;
    Ok(chunk)
}

impl<R: Read> Reader<R> {
    pub(super) fn open(mut input: R, password: &str) -> Outcome<Self> {
        let header = read_header(&mut input)?;
        let number =
            |at: usize| u32::from_be_bytes(header[at..at + 4].try_into().expect("four bytes"));
        let cost = Cost {
            m_kib: number(10),
            passes: number(14),
            lanes: number(18),
        };
        if !cost.acceptable() {
            return Err(fail("backup_damaged", "unreasonable Argon2 parameters"));
        }
        let key = derive(password, &header, cost)?;
        Self::start(input, &key)
    }

    /// For the check of a file that has just been written.
    pub(super) fn with_key(mut input: R, key: &FileKey) -> Outcome<Self> {
        read_header(&mut input)?;
        Self::start(input, key)
    }

    /// The first chunk is opened here, so a wrong password is known at once.
    fn start(mut input: R, key: &FileKey) -> Outcome<Self> {
        let ahead = read_chunk(&mut input)?;
        let mut reader = Self {
            input,
            cipher: ChaCha20Poly1305::new(Key::from_slice(&key[..])),
            ahead,
            open: Zeroizing::new(Vec::new()),
            at: 0,
            index: 0,
            done: false,
        };
        reader.advance().map_err(|e| {
            if e.code() == "backup_damaged" {
                fail("backup_wrong_password", "first chunk")
            } else {
                e
            }
        })?;
        Ok(reader)
    }

    fn advance(&mut self) -> Outcome<()> {
        let mut chunk = Zeroizing::new(std::mem::take(&mut self.ahead));
        self.ahead = read_chunk(&mut self.input)?;
        let last = self.ahead.is_empty();
        let size = chunk
            .len()
            .checked_sub(TAG)
            .ok_or_else(|| fail("backup_damaged", "file is cut"))?;
        let tag = *chacha20poly1305::Tag::from_slice(&chunk[size..]);
        self.cipher
            .decrypt_in_place_detached(&nonce(last, self.index), &[], &mut chunk[..size], &tag)
            .map_err(|_| fail("backup_damaged", format!("chunk {}", self.index)))?;
        self.open.drain(..self.at);
        self.at = 0;
        self.open.extend_from_slice(&chunk[..size]);
        self.index += 1;
        self.done = last;
        Ok(())
    }

    fn fill(&mut self, size: usize) -> Outcome<bool> {
        while self.open.len() - self.at < size {
            if self.done {
                return Ok(false);
            }
            self.advance()?;
        }
        Ok(true)
    }

    /// The next record, or `None` after the authenticated end of the file.
    pub(super) fn record(&mut self) -> Outcome<Option<(u8, Zeroizing<Vec<u8>>)>> {
        if !self.fill(5)? {
            return if self.open.len() == self.at {
                Ok(None)
            } else {
                Err(fail("backup_damaged", "record is cut"))
            };
        }
        let head = &self.open[self.at..self.at + 5];
        let kind = head[0];
        let size = u32::from_be_bytes(head[1..].try_into().expect("four bytes")) as usize;
        if size > MAX_RECORD || !self.fill(5 + size)? {
            return Err(fail("backup_damaged", "record is cut"));
        }
        let start = self.at + 5;
        self.at = start + size;
        Ok(Some((
            kind,
            Zeroizing::new(self.open[start..self.at].to_vec()),
        )))
    }
}

fn read_header(input: &mut impl Read) -> Outcome<[u8; HEADER]> {
    let mut header = [0u8; HEADER];
    let mut size = 0;
    while size < HEADER {
        match input.read(&mut header[size..])? {
            0 => break,
            read => size += read,
        }
    }
    if size < HEADER || &header[..8] != MAGIC {
        return Err(fail("backup_not_a_backup", "no backup header"));
    }
    if u16::from_be_bytes([header[8], header[9]]) != VERSION {
        return Err(fail("backup_newer_format", "unknown container version"));
    }
    Ok(header)
}

// ------------------------------------------------------------- database rows

pub(super) fn encode_row(row: &[Value]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![row.len() as u8]);
    let field = |out: &mut Vec<u8>, tag: u8, data: &[u8]| {
        out.push(tag);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    };
    for value in row {
        match value {
            Value::Null => out.push(0),
            Value::Integer(number) => {
                out.push(1);
                out.extend_from_slice(&number.to_be_bytes());
            }
            Value::Blob(data) => field(&mut out, 2, data),
            Value::Text(text) => field(&mut out, 3, text.as_bytes()),
            // No table of ours has a REAL column.
            Value::Real(_) => out.push(0),
        }
    }
    out
}

pub(super) fn decode_row(mut data: &[u8]) -> Outcome<Vec<Value>> {
    fn take<'a>(data: &mut &'a [u8], size: usize) -> Outcome<&'a [u8]> {
        if data.len() < size {
            return Err(fail("backup_damaged", "row is cut"));
        }
        let (head, rest) = data.split_at(size);
        *data = rest;
        Ok(head)
    }
    fn field<'a>(data: &mut &'a [u8]) -> Outcome<&'a [u8]> {
        let size = u32::from_be_bytes(take(data, 4)?.try_into().expect("four bytes"));
        take(data, size as usize)
    }
    let count = take(&mut data, 1)?[0];
    let mut row = Vec::with_capacity(count.into());
    for _ in 0..count {
        row.push(match take(&mut data, 1)?[0] {
            0 => Value::Null,
            1 => Value::Integer(i64::from_be_bytes(
                take(&mut data, 8)?.try_into().expect("eight bytes"),
            )),
            2 => Value::Blob(field(&mut data)?.to_vec()),
            3 => Value::Text(
                String::from_utf8(field(&mut data)?.to_vec())
                    .map_err(|_| fail("backup_damaged", "text is not UTF-8"))?,
            ),
            _ => return Err(fail("backup_damaged", "unknown value type")),
        });
    }
    if !data.is_empty() {
        return Err(fail("backup_damaged", "row has a tail"));
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const CHEAP: Cost = Cost {
        m_kib: 64,
        passes: 1,
        lanes: 1,
    };
    const PASSWORD: &str = "длинный пароль 1";

    fn file(sizes: &[usize]) -> Vec<u8> {
        let (mut writer, _) = Writer::create(Vec::new(), PASSWORD, CHEAP).unwrap();
        for (kind, size) in sizes.iter().enumerate() {
            writer.record(kind as u8, &vec![kind as u8; *size]).unwrap();
        }
        writer.finish().unwrap()
    }
    fn read(data: &[u8], password: &str) -> Outcome<Vec<(u8, usize)>> {
        let mut reader = Reader::open(data, password)?;
        let mut seen = Vec::new();
        while let Some((kind, body)) = reader.record()? {
            assert!(body.iter().all(|byte| *byte == kind));
            seen.push((kind, body.len()));
        }
        Ok(seen)
    }

    #[test]
    fn records_survive_every_chunk_border() {
        // 5 bytes of record header: sizes around one and two full chunks.
        for size in [
            0,
            1,
            CHUNK - 6,
            CHUNK - 5,
            CHUNK - 4,
            2 * CHUNK - 5,
            3 * CHUNK + 7,
        ] {
            let data = file(&[size, 3, size]);
            assert_eq!(
                read(&data, PASSWORD).unwrap(),
                [(0, size), (1, 3), (2, size)]
            );
        }
        assert_eq!(read(&file(&[]), PASSWORD).unwrap(), []);
    }

    #[test]
    fn wrong_password_and_every_kind_of_damage_have_their_code() {
        let data = file(&[CHUNK, CHUNK, 100]);
        let code = |data: &[u8], password: &str| read(data, password).unwrap_err().code();
        assert_eq!(code(&data, "длинный пароль 2"), "backup_wrong_password");
        assert_eq!(code(b"", PASSWORD), "backup_not_a_backup");
        assert_eq!(code(&[7; 500], PASSWORD), "backup_not_a_backup");
        let with = |at: usize, byte: u8| {
            let mut data = data.clone();
            data[at] = byte;
            data
        };
        assert_eq!(code(&with(9, 2), PASSWORD), "backup_newer_format");
        // 64 KiB of memory becomes 16 MiB + 64 KiB: allowed, but another key.
        assert_eq!(code(&with(11, 1), PASSWORD), "backup_wrong_password");
        // 4 GiB: refused before anything is allocated.
        assert_eq!(code(&with(10, 0xff), PASSWORD), "backup_damaged");
        assert_eq!(
            code(&with(HEADER - 1, !data[HEADER - 1]), PASSWORD),
            "backup_wrong_password"
        );
        let second = HEADER + CHUNK + TAG;
        assert_eq!(
            code(&with(second + 9, !data[second + 9]), PASSWORD),
            "backup_damaged"
        );
        // Cut exactly between two chunks: only the "last" mark reveals it.
        assert_eq!(code(&data[..second], PASSWORD), "backup_wrong_password");
        assert_eq!(
            code(&data[..second + CHUNK + TAG], PASSWORD),
            "backup_damaged"
        );
        assert_eq!(code(&data[..data.len() - 1], PASSWORD), "backup_damaged");
        assert_eq!(
            code(&[&data[..], &[0]].concat(), PASSWORD),
            "backup_damaged"
        );
        let mut swapped = data.clone();
        swapped[HEADER..second].copy_from_slice(&data[second..second + CHUNK + TAG]);
        assert_eq!(code(&swapped, PASSWORD), "backup_wrong_password");
    }

    #[test]
    fn same_content_never_repeats_key_or_ciphertext() {
        let (first, second) = (file(&[50]), file(&[50]));
        assert_ne!(first[..HEADER], second[..HEADER]);
        assert_ne!(first[HEADER..], second[HEADER..]);
    }

    #[test]
    fn rows_round_trip_and_reject_damage() {
        let row = vec![
            Value::Null,
            Value::Integer(-5),
            Value::Blob(vec![1, 2, 3]),
            Value::Text("привет".into()),
            Value::Blob(vec![]),
        ];
        let data = encode_row(&row);
        assert_eq!(decode_row(&data).unwrap(), row);
        for size in 0..data.len() {
            assert!(decode_row(&data[..size]).is_err());
        }
        assert!(decode_row(&[&data[..], &[0]].concat()).is_err());
        assert!(decode_row(&[1, 9]).is_err());
    }

    #[test]
    fn production_cost_is_what_the_adr_says_and_acceptable() {
        assert_eq!(
            COST,
            Cost {
                m_kib: 65536,
                passes: 3,
                lanes: 1
            }
        );
        assert!(COST.acceptable() && CHEAP.acceptable());
        for bad in [
            Cost { m_kib: 0, ..COST },
            Cost {
                m_kib: 256 * 1024 + 1,
                ..COST
            },
            Cost { passes: 11, ..COST },
            Cost { lanes: 0, ..COST },
            Cost { lanes: 5, ..COST },
        ] {
            assert!(!bad.acceptable());
        }
    }
}
