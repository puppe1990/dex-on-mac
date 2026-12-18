//! DeviceAddInd from ConnProtBuildDeviceAddInd in ss_conn_lib2.dylib.
//!
//! Evidence: builders at 0x2a41c (3-string), 0x2a500 (USB), 0x2a67c (empty).
//! Header template 0x3d7d0 = CONN + revision 7. Indication kind 3 at 0xc.
//! There is no request_id; the first 64-byte string slot starts at 0x10.

use crate::codec::{read_cstring, read_u32, CodecError};
use crate::header::{ConnStackHeader, HEADER_LEN};
use crate::message::{MessageKind, MessageRevision};

/// DeviceAddInd size from `mov w8, #0x1e8` and the `__const` template at 0x3d7d0.
pub const DEVICE_ADD_IND_LEN: usize = 0x1e8;
const SLOT_LEN: usize = 64;
const SLOT_A_OFF: usize = 0x10;
const SLOT_B_OFF: usize = 0x50;
const SLOT_C_OFF: usize = 0x90;
const VID_OFF: usize = 0xd0;
const PID_OFF: usize = 0xd2;
const SERIAL_OFF: usize = 0xd4;
const SERIAL_LEN: usize = 256;
const EXTRA_OFF: usize = 0x1d4;
const EXTRA_COUNT: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAddInd {
    pub slot_a: String,
    pub slot_b: String,
    pub slot_c: String,
    pub vid: u16,
    pub pid: u16,
    pub serial: String,
    pub extra: [i32; EXTRA_COUNT],
}

fn parse_device_add_header(bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.len() < DEVICE_ADD_IND_LEN {
        return Err(CodecError::Truncated {
            got: bytes.len(),
            expected: DEVICE_ADD_IND_LEN,
        });
    }
    let header = ConnStackHeader::parse(bytes).map_err(|err| match err {
        crate::header::HeaderError::Truncated { got, expected } => {
            CodecError::Truncated { got, expected }
        }
        crate::header::HeaderError::BadMagic { got } => CodecError::BadMagic { got },
        crate::header::HeaderError::SizeBelowHeader { size } => CodecError::WrongSize {
            got: size,
            expected: DEVICE_ADD_IND_LEN as u32,
        },
    })?;
    if header.revision != MessageRevision::DeviceAddInd {
        return Err(CodecError::WrongRevision {
            got: header.revision.to_u32(),
            expected: MessageRevision::DeviceAddInd.to_u32(),
        });
    }
    if header.size != DEVICE_ADD_IND_LEN as u32 {
        return Err(CodecError::WrongSize {
            got: header.size,
            expected: DEVICE_ADD_IND_LEN as u32,
        });
    }
    let kind = read_u32(bytes, HEADER_LEN);
    if kind != MessageKind::Indication.to_u32() {
        return Err(CodecError::WrongKind {
            got: kind,
            expected: MessageKind::Indication.to_u32(),
        });
    }
    Ok(())
}

pub fn parse_device_add_ind(bytes: &[u8]) -> Result<DeviceAddInd, CodecError> {
    parse_device_add_header(bytes)?;
    Ok(DeviceAddInd {
        slot_a: read_cstring(&bytes[SLOT_A_OFF..SLOT_A_OFF + SLOT_LEN]),
        slot_b: read_cstring(&bytes[SLOT_B_OFF..SLOT_B_OFF + SLOT_LEN]),
        slot_c: read_cstring(&bytes[SLOT_C_OFF..SLOT_C_OFF + SLOT_LEN]),
        vid: u16::from_le_bytes(bytes[VID_OFF..VID_OFF + 2].try_into().unwrap()),
        pid: u16::from_le_bytes(bytes[PID_OFF..PID_OFF + 2].try_into().unwrap()),
        serial: read_cstring(&bytes[SERIAL_OFF..SERIAL_OFF + SERIAL_LEN]),
        extra: extra_ints(bytes),
    })
}

fn extra_ints(bytes: &[u8]) -> [i32; EXTRA_COUNT] {
    let mut extra = [0i32; EXTRA_COUNT];
    for (i, slot) in extra.iter_mut().enumerate() {
        let at = EXTRA_OFF + i * 4;
        *slot = i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    }
    extra
}

pub fn encode_device_add_ind(_ind: &DeviceAddInd) -> [u8; DEVICE_ADD_IND_LEN] {
    unimplemented!("encode_device_add_ind")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;
    use fake::{Fake, Faker};

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn fake_ascii(max: usize) -> String {
        let len: usize = (1..=max).fake();
        (0..len)
            .map(|_| {
                let offset: u8 = (0..26).fake();
                (b'a' + offset) as char
            })
            .collect()
    }

    fn write_slot(buf: &mut [u8], at: usize, text: &str) {
        let copy = text.len().min(SLOT_LEN - 1);
        buf[at..at + copy].copy_from_slice(&text.as_bytes()[..copy]);
    }

    fn header_bytes(slot_a: &str, slot_b: &str, slot_c: &str) -> [u8; DEVICE_ADD_IND_LEN] {
        let mut bytes = [0u8; DEVICE_ADD_IND_LEN];
        bytes[0..4].copy_from_slice(&CONN_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&7u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&(DEVICE_ADD_IND_LEN as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&3u32.to_le_bytes());
        write_slot(&mut bytes, SLOT_A_OFF, slot_a);
        write_slot(&mut bytes, SLOT_B_OFF, slot_b);
        write_slot(&mut bytes, SLOT_C_OFF, slot_c);
        bytes
    }

    #[test]
    fn device_add_ind_is_488_bytes_with_three_64_byte_string_slots() {
        let slot_a = fake_ascii(20);
        let slot_b = fake_ascii(20);
        let slot_c = fake_ascii(20);
        let bytes = header_bytes(&slot_a, &slot_b, &slot_c);
        assert_eq!(bytes.len(), 0x1e8);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 7);
        assert_eq!(le_u32(&bytes, 8), 0x1e8);
        assert_eq!(le_u32(&bytes, 12), 3);
        let parsed = parse_device_add_ind(&bytes).expect("parse");
        assert_eq!(parsed.slot_a, slot_a);
        assert_eq!(parsed.slot_b, slot_b);
        assert_eq!(parsed.slot_c, slot_c);
    }

    fn le_u16(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }

    #[test]
    fn device_add_ind_usb_stores_vid_pid_and_256_byte_serial() {
        let slot_a = fake_ascii(12);
        let slot_b = fake_ascii(12);
        let slot_c = fake_ascii(12);
        let vid: u16 = (0x6800..0x68ff).fake();
        let pid: u16 = (0x6800..0x68ff).fake();
        let serial = fake_ascii(24);
        let mut bytes = header_bytes(&slot_a, &slot_b, &slot_c);
        bytes[VID_OFF..VID_OFF + 2].copy_from_slice(&vid.to_le_bytes());
        bytes[PID_OFF..PID_OFF + 2].copy_from_slice(&pid.to_le_bytes());
        write_slot(&mut bytes, SERIAL_OFF, &serial);
        assert_eq!(le_u16(&bytes, VID_OFF), vid);
        assert_eq!(le_u16(&bytes, PID_OFF), pid);
        let parsed = parse_device_add_ind(&bytes).expect("parse");
        assert_eq!(parsed.vid, vid);
        assert_eq!(parsed.pid, pid);
        assert_eq!(parsed.serial, serial);
        assert_eq!(parsed.slot_a, slot_a);
    }

    #[test]
    fn device_add_ind_usb_stores_five_ints_after_serial() {
        let extra: [i32; EXTRA_COUNT] = [
            Faker.fake(),
            Faker.fake(),
            Faker.fake(),
            Faker.fake(),
            Faker.fake(),
        ];
        let mut bytes = header_bytes("a", "b", "c");
        for (i, value) in extra.iter().enumerate() {
            let at = EXTRA_OFF + i * 4;
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let parsed = parse_device_add_ind(&bytes).expect("parse");
        assert_eq!(parsed.extra, extra);
    }

    #[test]
    fn parse_device_add_ind_rejects_truncated_buffer() {
        let got = 16usize;
        let err = parse_device_add_ind(&[0u8; 16]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: DEVICE_ADD_IND_LEN
            }
        );
    }

    #[test]
    fn parse_device_add_ind_rejects_request_kind() {
        let mut bytes = header_bytes("a", "b", "c");
        bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
        let err = parse_device_add_ind(&bytes).expect_err("kind");
        assert_eq!(
            err,
            CodecError::WrongKind {
                got: 1,
                expected: 3
            }
        );
    }
}
