//! Bounded byte-string adapters; CBOR uses bytes, JSON retains an array.
use serde::{
    de::{Error, SeqAccess, Visitor},
    Deserializer, Serializer,
};
use std::fmt;
struct Bounded<const MAX: usize>;
impl<'de, const MAX: usize> Visitor<'de> for Bounded<MAX> {
    type Value = Vec<u8>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "at most {MAX} bytes")
    }
    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
        if bytes.len() > MAX {
            return Err(E::custom("mailbox bytes exceed bound"));
        }
        Ok(bytes.to_vec())
    }
    fn visit_borrowed_bytes<E: Error>(self, bytes: &'de [u8]) -> Result<Vec<u8>, E> {
        self.visit_bytes(bytes)
    }
    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Vec<u8>, E> {
        if bytes.len() > MAX {
            return Err(E::custom("mailbox bytes exceed bound"));
        }
        Ok(bytes)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
        if seq.size_hint().is_some_and(|n| n > MAX) {
            return Err(A::Error::custom("mailbox sequence exceeds bound"));
        }
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
        while let Some(byte) = seq.next_element()? {
            if out.len() == MAX {
                return Err(A::Error::custom("mailbox sequence exceeds bound"));
            }
            out.push(byte);
        }
        Ok(out)
    }
}
macro_rules! adapter {
    ($name:ident,$max:expr) => {
        pub(crate) mod $name {
            use super::*;
            pub fn serialize<S: Serializer>(value: &[u8], s: S) -> Result<S::Ok, S::Error> {
                if value.len() > $max {
                    return Err(serde::ser::Error::custom("mailbox bytes exceed bound"));
                }
                s.serialize_bytes(value)
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
                d.deserialize_bytes(Bounded::<$max>)
            }
        }
    };
}
adapter!(peer, 80);
adapter!(wire, { crate::protocol::mailbox::MAX_WIRE });
