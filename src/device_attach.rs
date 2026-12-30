//! `DeviceAttachInd` (revision 13, 0x10 bytes, kind 3) that the phone pushes
//! asynchronously on bulk IN.
//!
//! Evidence: `Connsvc_USB_MessageIndicationHandler` @ 0x100034b2c in
//! `ss_conn_service2` routes MessageId 0xd to
//! `Connsvc_USB_DeviceAttachedIndicationHandler` @ 0x10003c128. The frame is
//! only the 12-byte ConnProt header plus the 4-byte kind (no request id).

use crate::codec::{read_u32, CodecError};
use crate::header::{ConnStackHeader, HeaderError, HEADER_LEN};
use crate::message::{MessageKind, MessageRevision};

pub const DEVICE_ATTACH_IND_LEN: usize = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceAttachInd;

pub fn encode_device_attach_ind() -> [u8; DEVICE_ATTACH_IND_LEN] {
    let header = ConnStackHeader::new(
        MessageRevision::DeviceAttachInd,
        DEVICE_ATTACH_IND_LEN as u32,
    )
    .expect("DeviceAttachInd size 0x10 is above the 12-byte ConnProt header");
    let mut bytes = [0u8; DEVICE_ATTACH_IND_LEN];
    bytes[..HEADER_LEN].copy_from_slice(&header.encode());
    bytes[HEADER_LEN..HEADER_LEN + 4]
        .copy_from_slice(&MessageKind::Indication.to_u32().to_le_bytes());
    bytes
}

pub fn parse_device_attach_ind(bytes: &[u8]) -> Result<DeviceAttachInd, CodecError> {
    if bytes.len() < DEVICE_ATTACH_IND_LEN {
        return Err(CodecError::Truncated {
            got: bytes.len(),
            expected: DEVICE_ATTACH_IND_LEN,
        });
    }
    require_header(bytes)?;
    require_kind(bytes)?;
    Ok(DeviceAttachInd)
}

pub fn is_device_attach_ind(bytes: &[u8]) -> bool {
    parse_device_attach_ind(bytes).is_ok()
}

fn require_header(bytes: &[u8]) -> Result<(), CodecError> {
    let header = ConnStackHeader::parse(bytes).map_err(map_header_error)?;
    if header.revision != MessageRevision::DeviceAttachInd {
        return Err(CodecError::WrongRevision {
            got: header.revision.to_u32(),
            expected: MessageRevision::DeviceAttachInd.to_u32(),
        });
    }
    if header.size != DEVICE_ATTACH_IND_LEN as u32 {
        return Err(CodecError::WrongSize {
            got: header.size,
            expected: DEVICE_ATTACH_IND_LEN as u32,
        });
    }
    Ok(())
}

fn require_kind(bytes: &[u8]) -> Result<(), CodecError> {
    let kind = read_u32(bytes, HEADER_LEN);
    if kind != MessageKind::Indication.to_u32() {
        return Err(CodecError::WrongKind {
            got: kind,
            expected: MessageKind::Indication.to_u32(),
        });
    }
    Ok(())
}

fn map_header_error(err: HeaderError) -> CodecError {
    match err {
        HeaderError::Truncated { got, expected } => CodecError::Truncated { got, expected },
        HeaderError::BadMagic { got } => CodecError::BadMagic { got },
        HeaderError::SizeBelowHeader { size } => CodecError::WrongSize {
            got: size,
            expected: DEVICE_ATTACH_IND_LEN as u32,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;

    fn raw_frame(revision: u32, size: u32, kind: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; DEVICE_ATTACH_IND_LEN];
        bytes[0..4].copy_from_slice(&CONN_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&revision.to_le_bytes());
        bytes[8..12].copy_from_slice(&size.to_le_bytes());
        bytes[12..16].copy_from_slice(&kind.to_le_bytes());
        bytes
    }

    #[test]
    fn device_attach_ind_is_the_sixteen_live_bytes() {
        let bytes = encode_device_attach_ind();
        assert_eq!(
            bytes.to_vec(),
            vec![
                0x43, 0x4f, 0x4e, 0x4e, 0x0d, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x03, 0x00,
                0x00, 0x00
            ]
        );
        assert_eq!(
            parse_device_attach_ind(&bytes).expect("parse"),
            DeviceAttachInd
        );
    }

    #[test]
    fn is_device_attach_ind_rejects_other_frames() {
        assert!(is_device_attach_ind(&encode_device_attach_ind()));
        assert!(!is_device_attach_ind(&[]));
        assert!(!is_device_attach_ind(&raw_frame(2, 0x10, 3)));
        assert!(!is_device_attach_ind(&raw_frame(13, 0x10, 1)));
        assert!(!is_device_attach_ind(&raw_frame(13, 0x14, 3)));
    }

    #[test]
    fn parse_rejects_truncated_buffer() {
        let got = 8usize;
        let err = parse_device_attach_ind(&[0u8; 8]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: DEVICE_ATTACH_IND_LEN
            }
        );
    }

    #[test]
    fn parse_rejects_bad_magic() {
        let mut bytes = encode_device_attach_ind();
        bytes[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let err = parse_device_attach_ind(&bytes).expect_err("magic");
        assert_eq!(err, CodecError::BadMagic { got: 0xdead_beef });
    }

    #[test]
    fn parse_rejects_wrong_revision() {
        let bytes = raw_frame(12, 0x10, 3);
        let err = parse_device_attach_ind(&bytes).expect_err("revision");
        assert_eq!(
            err,
            CodecError::WrongRevision {
                got: 12,
                expected: 13
            }
        );
    }

    #[test]
    fn parse_rejects_wrong_size() {
        let bytes = raw_frame(13, 0x14, 3);
        let err = parse_device_attach_ind(&bytes).expect_err("size");
        assert_eq!(
            err,
            CodecError::WrongSize {
                got: 0x14,
                expected: 0x10
            }
        );
    }

    #[test]
    fn parse_rejects_wrong_kind() {
        let bytes = raw_frame(13, 0x10, 1);
        let err = parse_device_attach_ind(&bytes).expect_err("kind");
        assert_eq!(
            err,
            CodecError::WrongKind {
                got: 1,
                expected: 3
            }
        );
    }
}
