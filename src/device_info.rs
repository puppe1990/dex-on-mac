//! DeviceInfoRsp from `ConnProtBuildDeviceInfoRsp` at 0x2afa8 (`ss_conn_lib2.dylib`).
//!
//! Rev 9, size 0xd8, kind 2. request_id @0x10, status @0x14, then three 64-byte
//! cstrings: Suid @0x18, Model @0x58, Daemon file version @0x98 (logs
//! `Connsvc_USB_GetDeviceInfo`).

use crate::codec::{parse_prefix, read_cstring, read_u32, write_cstring, write_prefix, CodecError};
use crate::message::{MessageKind, MessageRevision};

pub const DEVICE_INFO_RSP_LEN: usize = 0xd8;
const SUID_OFF: usize = 0x18;
const MODEL_OFF: usize = 0x58;
const DAEMON_OFF: usize = 0x98;
const SLOT_LEN: usize = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfoRsp {
    pub request_id: u32,
    pub status: u32,
    pub suid: String,
    pub model: String,
    pub daemon_file_version: String,
}

pub fn encode_device_info_rsp(rsp: &DeviceInfoRsp) -> [u8; DEVICE_INFO_RSP_LEN] {
    let mut bytes = [0u8; DEVICE_INFO_RSP_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::DeviceInfo,
        DEVICE_INFO_RSP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    write_cstring(
        &mut bytes[SUID_OFF..SUID_OFF + SLOT_LEN],
        &rsp.suid,
        SLOT_LEN - 1,
    );
    write_cstring(
        &mut bytes[MODEL_OFF..MODEL_OFF + SLOT_LEN],
        &rsp.model,
        SLOT_LEN - 1,
    );
    write_cstring(
        &mut bytes[DAEMON_OFF..DAEMON_OFF + SLOT_LEN],
        &rsp.daemon_file_version,
        SLOT_LEN - 1,
    );
    bytes
}

pub fn parse_device_info_rsp(bytes: &[u8]) -> Result<DeviceInfoRsp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        DEVICE_INFO_RSP_LEN,
        MessageRevision::DeviceInfo,
        MessageKind::Response,
        DEVICE_INFO_RSP_LEN as u32,
    )?;
    Ok(DeviceInfoRsp {
        request_id,
        status: read_u32(rest, 0),
        suid: read_cstring(&bytes[SUID_OFF..SUID_OFF + SLOT_LEN]),
        model: read_cstring(&bytes[MODEL_OFF..MODEL_OFF + SLOT_LEN]),
        daemon_file_version: read_cstring(&bytes[DAEMON_OFF..DAEMON_OFF + SLOT_LEN]),
    })
}

pub fn format_device_info_rsp(rsp: &DeviceInfoRsp) -> String {
    format!(
        "device info status={} model={} suid={} daemon={}",
        rsp.status, rsp.model, rsp.suid, rsp.daemon_file_version
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_id_req, CodecError, IdReq};
    use crate::header::CONN_MAGIC;
    use crate::message::MessageRevision;
    use fake::{Fake, Faker};

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn fake_ascii(len: usize) -> String {
        (0..len)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect()
    }

    fn fake_rsp() -> DeviceInfoRsp {
        DeviceInfoRsp {
            request_id: Faker.fake(),
            status: 0,
            suid: fake_ascii(8),
            model: "SM-G9650".into(),
            daemon_file_version: "2.17.2.0".into(),
        }
    }

    #[test]
    fn device_info_req_is_twenty_bytes_with_revision_nine() {
        let request_id: u32 = Faker.fake();
        let bytes = encode_id_req(IdReq {
            revision: MessageRevision::DeviceInfo,
            request_id,
        });
        assert_eq!(bytes.len(), 0x14);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 9);
        assert_eq!(le_u32(&bytes, 8), 0x14);
        assert_eq!(le_u32(&bytes, 12), 1);
        assert_eq!(le_u32(&bytes, 16), request_id);
    }

    #[test]
    fn device_info_rsp_roundtrips_suid_model_and_daemon_version() {
        let rsp = fake_rsp();
        let bytes = encode_device_info_rsp(&rsp);
        assert_eq!(bytes.len(), 0xd8);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 9);
        assert_eq!(le_u32(&bytes, 8), 0xd8);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), rsp.request_id);
        assert_eq!(le_u32(&bytes, 20), rsp.status);
        assert_eq!(parse_device_info_rsp(&bytes).expect("parse"), rsp);
    }

    #[test]
    fn parse_device_info_rsp_rejects_wrong_revision() {
        let mut bytes = encode_device_info_rsp(&fake_rsp());
        bytes[4..8].copy_from_slice(&MessageRevision::Version.to_u32().to_le_bytes());
        let err = parse_device_info_rsp(&bytes).expect_err("revision");
        assert_eq!(
            err,
            CodecError::WrongRevision {
                got: MessageRevision::Version.to_u32(),
                expected: MessageRevision::DeviceInfo.to_u32()
            }
        );
    }

    #[test]
    fn parse_device_info_rsp_rejects_truncated_buffer() {
        let got = 0x20usize;
        let err = parse_device_info_rsp(&[0u8; 0x20]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: 0xd8
            }
        );
    }

    #[test]
    fn format_device_info_rsp_prints_status_model_suid_and_daemon_version() {
        let rsp = fake_rsp();
        assert_eq!(
            format_device_info_rsp(&rsp),
            format!(
                "device info status={} model={} suid={} daemon={}",
                rsp.status, rsp.model, rsp.suid, rsp.daemon_file_version
            )
        );
    }
}
