//! USB gadget bulk frames from `ss_conn_service2`.
//!
//! CSSVC is the `DlSetDebugParameter` tag in `Connsvc_Settings_ConfigRead`,
//! not on-wire magic. Bulk carries ConnProt: CONN + MessageId + MessageLength.

use crate::header::{ConnStackHeader, HeaderError, CONN_MAGIC, HEADER_LEN};
use crate::message::MessageRevision;

/// Minimum MessageLength from `Connsvc_Service_IsValidate` (`0xf < param_1[2]`).
pub const USB_MIN_MESSAGE_LEN: usize = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbGadgetFrame {
    pub message_id: MessageRevision,
    pub message_length: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbFrameError {
    Truncated { got: usize, expected: usize },
    SignatureMismatch { got: u32 },
    MessageLengthTooShort { got: u32, expected: u32 },
    LengthMismatch { got: usize, declared: u32 },
}

pub fn parse_usb_frame(bytes: &[u8]) -> Result<UsbGadgetFrame, UsbFrameError> {
    let header = ConnStackHeader::parse(bytes).map_err(header_error)?;
    Ok(UsbGadgetFrame {
        message_id: header.revision,
        message_length: header.size,
        payload: bytes[HEADER_LEN..].to_vec(),
    })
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
    }
}
