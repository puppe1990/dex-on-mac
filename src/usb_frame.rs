//! USB gadget bulk frames from `ss_conn_service2`.
//!
//! CSSVC is the `DlSetDebugParameter` tag in `Connsvc_Settings_ConfigRead`,
//! not on-wire magic. Bulk carries ConnProt: CONN + MessageId + MessageLength.

use crate::header::{ConnStackHeader, HeaderError, HEADER_LEN};
use crate::message::{MessageKind, MessageRevision};

/// Minimum MessageLength from `Connsvc_Service_IsValidate` (`0xf < param_1[2]`).
pub const USB_MIN_MESSAGE_LEN: usize = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbGadgetFrame {
    pub message_id: MessageRevision,
    pub message_length: u32,
    pub message_type: MessageKind,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbFrameError {
    Truncated { got: usize, expected: usize },
    SignatureMismatch { got: u32 },
    MessageLengthTooShort { got: u32, expected: u32 },
    LengthMismatch { got: usize, declared: u32 },
}

impl std::fmt::Display for UsbFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { got, expected } => write!(
                f,
                "USB gadget frame truncated: got {got} bytes, expected {expected}"
            ),
            Self::SignatureMismatch { got } => {
                write!(f, "USB gadget signature {got:#010x} fora de CONN")
            }
            Self::MessageLengthTooShort { got, expected } => write!(
                f,
                "USB gadget MessageLength {got} too short to parse, expected at least {expected}"
            ),
            Self::LengthMismatch { got, declared } => write!(
                f,
                "USB gadget frame got {got} bytes, declared MessageLength {declared}"
            ),
        }
    }
}

pub fn encode_usb_frame(frame: &UsbGadgetFrame) -> Vec<u8> {
    let size = (HEADER_LEN + frame.payload.len()) as u32;
    let header = ConnStackHeader::new(frame.message_id, size)
        .expect("USB payload keeps MessageLength above the 12-byte header");
    let mut buf = header.encode().to_vec();
    buf.extend_from_slice(&frame.payload);
    buf
}

pub fn parse_usb_frame(bytes: &[u8]) -> Result<UsbGadgetFrame, UsbFrameError> {
    let header = ConnStackHeader::parse(bytes).map_err(header_error)?;
    reject_short_length(header.size)?;
    reject_length_mismatch(bytes.len(), header.size)?;
    Ok(UsbGadgetFrame {
        message_id: header.revision,
        message_length: header.size,
        message_type: message_type_at(bytes),
        payload: bytes[HEADER_LEN..].to_vec(),
    })
}

fn reject_short_length(size: u32) -> Result<(), UsbFrameError> {
    if size <= 0xf {
        return Err(UsbFrameError::MessageLengthTooShort {
            got: size,
            expected: USB_MIN_MESSAGE_LEN as u32,
        });
    }
    Ok(())
}

fn reject_length_mismatch(got: usize, declared: u32) -> Result<(), UsbFrameError> {
    if got != declared as usize {
        return Err(UsbFrameError::LengthMismatch { got, declared });
    }
    Ok(())
}

fn message_type_at(bytes: &[u8]) -> MessageKind {
    let raw = u32::from_le_bytes(bytes[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap());
    MessageKind::from_u32(raw)
}

fn header_error(err: HeaderError) -> UsbFrameError {
    match err {
        HeaderError::Truncated { got, expected } => UsbFrameError::Truncated { got, expected },
        HeaderError::BadMagic { got } => UsbFrameError::SignatureMismatch { got },
        HeaderError::SizeBelowHeader { size } => UsbFrameError::MessageLengthTooShort {
            got: size,
            expected: USB_MIN_MESSAGE_LEN as u32,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;
    use fake::{Fake, Faker};

    fn header_bytes(message_id: u32, length: u32) -> Vec<u8> {
        let mut buf = vec![0u8; length as usize];
        buf[0..4].copy_from_slice(&CONN_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&message_id.to_le_bytes());
        buf[8..12].copy_from_slice(&length.to_le_bytes());
        buf
    }

    #[test]
    fn parse_reads_conn_message_id_and_payload_after_twelve_byte_header() {
        let mut buf = header_bytes(2, USB_MIN_MESSAGE_LEN as u32);
        buf[12..16].copy_from_slice(&1u32.to_le_bytes());

        let frame = parse_usb_frame(&buf).expect("frame");
        assert_eq!(frame.message_id, MessageRevision::Version);
        assert_eq!(frame.message_length, USB_MIN_MESSAGE_LEN as u32);
        assert_eq!(frame.payload, 1u32.to_le_bytes());
        assert_eq!(frame.payload.len(), USB_MIN_MESSAGE_LEN - HEADER_LEN);
        assert_eq!(frame.message_type, MessageKind::Request);
    }

    #[test]
    fn parse_reads_indication_message_type_at_offset_c() {
        let mut buf = header_bytes(7, USB_MIN_MESSAGE_LEN as u32);
        buf[12..16].copy_from_slice(&3u32.to_le_bytes());
        let frame = parse_usb_frame(&buf).expect("frame");
        assert_eq!(frame.message_id, MessageRevision::DeviceAddInd);
        assert_eq!(frame.message_type, MessageKind::Indication);
    }

    #[test]
    fn parse_rejects_message_length_at_or_below_fifteen() {
        let got = 12u32;
        let buf = header_bytes(10, got);
        let err = parse_usb_frame(&buf).expect_err("short");
        assert_eq!(
            err,
            UsbFrameError::MessageLengthTooShort {
                got,
                expected: USB_MIN_MESSAGE_LEN as u32
            }
        );
    }

    #[test]
    fn parse_rejects_buffer_length_that_does_not_match_declared_size() {
        let mut buf = header_bytes(2, USB_MIN_MESSAGE_LEN as u32);
        buf[12..16].copy_from_slice(&1u32.to_le_bytes());
        buf.push(0xff);
        let err = parse_usb_frame(&buf).expect_err("mismatch");
        assert_eq!(
            err,
            UsbFrameError::LengthMismatch {
                got: buf.len(),
                declared: USB_MIN_MESSAGE_LEN as u32
            }
        );
    }

    #[test]
    fn parse_rejects_signature_that_is_not_conn() {
        let mut buf = header_bytes(2, USB_MIN_MESSAGE_LEN as u32);
        buf[12..16].copy_from_slice(&1u32.to_le_bytes());
        let got: u32 = Faker.fake();
        let got = if got == CONN_MAGIC { got ^ 1 } else { got };
        buf[0..4].copy_from_slice(&got.to_le_bytes());
        let err = parse_usb_frame(&buf).expect_err("signature");
        assert_eq!(err, UsbFrameError::SignatureMismatch { got });
    }

    #[test]
    fn encode_roundtrips_frame_with_fake_payload() {
        let body: Vec<u8> = (0..8).map(|_| Faker.fake::<u8>()).collect();
        let mut payload = MessageKind::Response.to_u32().to_le_bytes().to_vec();
        payload.extend_from_slice(&body);
        let frame = UsbGadgetFrame {
            message_id: MessageRevision::Connect,
            message_length: (HEADER_LEN + payload.len()) as u32,
            message_type: MessageKind::Response,
            payload: payload.clone(),
        };
        let encoded = encode_usb_frame(&frame);
        assert_eq!(&encoded[0..4], &CONN_MAGIC.to_le_bytes());
        assert_eq!(parse_usb_frame(&encoded).expect("roundtrip"), frame);
    }
}
