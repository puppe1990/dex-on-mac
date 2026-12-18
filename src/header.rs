//! ConnProt stack header from `ConnProtBuildHeader` in ss_conn_lib2.dylib.
//!
//! Evidence: Ghidra `ev_64ca96fae9935cb39bea029ede07bab7b90b1a3bb591d8ebb501d6770d8916b3`
//! (`*param_3 = 0x4e4e4f43; param_3[1] = revision; param_3[2] = size`).

use crate::message::MessageRevision;

/// ASCII `CONN` as little-endian u32 (`C O N N`).
pub const CONN_MAGIC: u32 = 0x4E4E4F43;
pub const HEADER_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnStackHeader {
    pub revision: MessageRevision,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderError {
    Truncated { got: usize, expected: usize },
    BadMagic { got: u32 },
    SizeBelowHeader { size: u32 },
}

impl ConnStackHeader {
    pub fn new(revision: MessageRevision, size: u32) -> Result<Self, HeaderError> {
        if size < HEADER_LEN as u32 {
            return Err(HeaderError::SizeBelowHeader { size });
        }
        Ok(Self { revision, size })
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&CONN_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&self.revision.to_u32().to_le_bytes());
        buf[8..12].copy_from_slice(&self.size.to_le_bytes());
        buf
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, HeaderError> {
        if bytes.len() < HEADER_LEN {
            return Err(HeaderError::Truncated {
                got: bytes.len(),
                expected: HEADER_LEN,
            });
        }
        let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        if magic != CONN_MAGIC {
            return Err(HeaderError::BadMagic { got: magic });
        }
        let revision =
            MessageRevision::from_u32(u32::from_le_bytes(bytes[4..8].try_into().unwrap()));
        let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        Ok(Self { revision, size })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake::{Fake, Faker};

    #[test]
    fn parse_reads_conn_magic_revision_and_size_little_endian() {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&CONN_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&2u32.to_le_bytes());
        buf[8..12].copy_from_slice(&0x14u32.to_le_bytes());

        let header = ConnStackHeader::parse(&buf).expect("header");
        assert_eq!(header.revision, MessageRevision::Version);
        assert_eq!(header.size, 0x14);
    }

    #[test]
    fn parse_rejects_buffer_shorter_than_twelve_bytes() {
        let got = 7usize;
        let err = ConnStackHeader::parse(&[0u8; 7]).expect_err("truncated");
        assert_eq!(
            err,
            HeaderError::Truncated {
                got,
                expected: HEADER_LEN
            }
        );
    }

    #[test]
    fn parse_rejects_magic_that_is_not_conn() {
        let mut buf = [0u8; HEADER_LEN];
        let got: u32 = Faker.fake();
        let got = if got == CONN_MAGIC { got ^ 1 } else { got };
        buf[0..4].copy_from_slice(&got.to_le_bytes());
        buf[8..12].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        let err = ConnStackHeader::parse(&buf).expect_err("bad magic");
        assert_eq!(err, HeaderError::BadMagic { got });
    }

    #[test]
    fn encode_roundtrips_version_request_size() {
        let header = ConnStackHeader::new(MessageRevision::Version, 0x14).expect("size");
        let encoded = header.encode();
        assert_eq!(&encoded[0..4], &CONN_MAGIC.to_le_bytes());
        assert_eq!(ConnStackHeader::parse(&encoded).expect("parse"), header);
    }

    #[test]
    fn new_rejects_size_below_header() {
        let size = 8u32;
        let err = ConnStackHeader::new(MessageRevision::KeepAlive, size).expect_err("small");
        assert_eq!(err, HeaderError::SizeBelowHeader { size });
    }
}
