//! ConnProt request/response codecs from `ConnProtBuild*` in ss_conn_lib2.dylib.
//!
//! Evidence: `connprot-funcs.txt` builders at 0x29cfc (SetMode), 0x29d48 (Version),
//! 0x2a3d0 (DeviceScan), 0x2b210 (KeepAlive). Connect lives in `connect.rs`.

use crate::header::{ConnStackHeader, HEADER_LEN};
use crate::message::{MessageKind, MessageRevision};

/// SetModeReq size from `mov w8, #0x18` in ConnProtBuildSetModeReq.
pub const SET_MODE_REQ_LEN: usize = 0x18;
/// SetModeRsp / KeepAliveRsp / DeviceScanRsp size from the 16-byte `__const` templates.
pub const STATUS_RSP_LEN: usize = 0x18;
/// VersionReq / KeepAliveReq / DeviceScanReq size from `mov w8, #0x14`.
pub const ID_REQ_LEN: usize = 0x14;
/// VersionRsp size from `mov w8, #0x60`.
pub const VERSION_RSP_LEN: usize = 0x60;

/// ConnLibCore_Service_SetMode accepts only 1 and 2 (`sub w8, w20, #1; cmp w8, #2; b.hs`).
pub const SERVICE_MODE_USB: u32 = 1;
pub const SERVICE_MODE_WIFI: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Truncated { got: usize, expected: usize },
    BadMagic { got: u32 },
    WrongRevision { got: u32, expected: u32 },
    WrongKind { got: u32, expected: u32 },
    WrongSize { got: u32, expected: u32 },
    WrongDataOffset { got: u32, expected: u32 },
    WrongDataLength { got: u32, expected: u32 },
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { got, expected } => write!(
                f,
                "ConnProt codec truncated: got {got} bytes, expected {expected}"
            ),
            Self::BadMagic { got } => write!(f, "ConnProt magic {got:#010x} fora de CONN"),
            Self::WrongRevision { got, expected } => {
                write!(f, "ConnProt revision {got} fora do esperado {expected}")
            }
            Self::WrongKind { got, expected } => {
                write!(f, "ConnProt kind {got} fora do esperado {expected}")
            }
            Self::WrongSize { got, expected } => {
                write!(f, "ConnProt size {got:#x} fora do esperado {expected:#x}")
            }
            Self::WrongDataOffset { got, expected } => {
                write!(
                    f,
                    "ConnProt data offset {got:#x} fora do esperado {expected:#x}"
                )
            }
            Self::WrongDataLength { got, expected } => {
                write!(
                    f,
                    "ConnProt data length {got:#x} fora do esperado {expected:#x}"
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetModeReq {
    pub request_id: u32,
    pub service_mode: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusRsp {
    pub revision: MessageRevision,
    pub request_id: u32,
    pub status: u32,
}

pub(crate) fn write_prefix(
    buf: &mut [u8],
    revision: MessageRevision,
    size: u32,
    kind: MessageKind,
    request_id: u32,
) {
    let header = ConnStackHeader::new(revision, size)
        .expect("codec sizes are above the 12-byte ConnProt header");
    buf[..HEADER_LEN].copy_from_slice(&header.encode());
    buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&kind.to_u32().to_le_bytes());
    buf[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&request_id.to_le_bytes());
}

pub(crate) fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub(crate) fn parse_prefix(
    bytes: &[u8],
    expected_len: usize,
    expected_revision: MessageRevision,
    expected_kind: MessageKind,
    expected_size: u32,
) -> Result<(u32, &[u8]), CodecError> {
    if bytes.len() < expected_len {
        return Err(CodecError::Truncated {
            got: bytes.len(),
            expected: expected_len,
        });
    }
    let header = ConnStackHeader::parse(bytes).map_err(|err| match err {
        crate::header::HeaderError::Truncated { got, expected } => {
            CodecError::Truncated { got, expected }
        }
        crate::header::HeaderError::BadMagic { got } => CodecError::BadMagic { got },
        crate::header::HeaderError::SizeBelowHeader { size } => CodecError::WrongSize {
            got: size,
            expected: expected_size,
        },
    })?;
    if header.revision != expected_revision {
        return Err(CodecError::WrongRevision {
            got: header.revision.to_u32(),
            expected: expected_revision.to_u32(),
        });
    }
    if header.size != expected_size {
        return Err(CodecError::WrongSize {
            got: header.size,
            expected: expected_size,
        });
    }
    let kind = read_u32(bytes, HEADER_LEN);
    if kind != expected_kind.to_u32() {
        return Err(CodecError::WrongKind {
            got: kind,
            expected: expected_kind.to_u32(),
        });
    }
    let request_id = read_u32(bytes, HEADER_LEN + 4);
    Ok((request_id, &bytes[HEADER_LEN + 8..expected_len]))
}

pub fn encode_set_mode_req(req: SetModeReq) -> [u8; SET_MODE_REQ_LEN] {
    let mut bytes = [0u8; SET_MODE_REQ_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::SetMode,
        SET_MODE_REQ_LEN as u32,
        MessageKind::Request,
        req.request_id,
    );
    bytes[20..24].copy_from_slice(&req.service_mode.to_le_bytes());
    bytes
}

pub fn parse_set_mode_req(bytes: &[u8]) -> Result<SetModeReq, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        SET_MODE_REQ_LEN,
        MessageRevision::SetMode,
        MessageKind::Request,
        SET_MODE_REQ_LEN as u32,
    )?;
    Ok(SetModeReq {
        request_id,
        service_mode: read_u32(rest, 0),
    })
}

pub fn encode_status_rsp(rsp: StatusRsp) -> [u8; STATUS_RSP_LEN] {
    let mut bytes = [0u8; STATUS_RSP_LEN];
    write_prefix(
        &mut bytes,
        rsp.revision,
        STATUS_RSP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    bytes
}

pub fn parse_status_rsp(bytes: &[u8], expected: MessageRevision) -> Result<StatusRsp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        STATUS_RSP_LEN,
        expected,
        MessageKind::Response,
        STATUS_RSP_LEN as u32,
    )?;
    Ok(StatusRsp {
        revision: expected,
        request_id,
        status: read_u32(rest, 0),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRsp {
    pub request_id: u32,
    pub status: u32,
    pub major: u32,
    pub minor: u32,
    pub version: String,
}

const VERSION_STRING_OFF: usize = 0x20;
const VERSION_STRING_MAX: usize = 0x3f;

pub(crate) fn write_cstring(slot: &mut [u8], text: &str, max_copy: usize) {
    let copy_len = text.len().min(max_copy).min(slot.len());
    slot[..copy_len].copy_from_slice(&text.as_bytes()[..copy_len]);
}

pub(crate) fn read_cstring(slot: &[u8]) -> String {
    let end = slot.iter().position(|b| *b == 0).unwrap_or(slot.len());
    String::from_utf8_lossy(&slot[..end]).into_owned()
}

pub fn encode_version_rsp(rsp: &VersionRsp) -> [u8; VERSION_RSP_LEN] {
    let mut bytes = [0u8; VERSION_RSP_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::Version,
        VERSION_RSP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    bytes[24..28].copy_from_slice(&rsp.major.to_le_bytes());
    bytes[28..32].copy_from_slice(&rsp.minor.to_le_bytes());
    write_cstring(
        &mut bytes[VERSION_STRING_OFF..],
        &rsp.version,
        VERSION_STRING_MAX,
    );
    bytes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdReq {
    pub revision: MessageRevision,
    pub request_id: u32,
}

pub fn encode_id_req(req: IdReq) -> [u8; ID_REQ_LEN] {
    let mut bytes = [0u8; ID_REQ_LEN];
    write_prefix(
        &mut bytes,
        req.revision,
        ID_REQ_LEN as u32,
        MessageKind::Request,
        req.request_id,
    );
    bytes
}

pub fn parse_id_req(bytes: &[u8], expected: MessageRevision) -> Result<IdReq, CodecError> {
    let (request_id, _) = parse_prefix(
        bytes,
        ID_REQ_LEN,
        expected,
        MessageKind::Request,
        ID_REQ_LEN as u32,
    )?;
    Ok(IdReq {
        revision: expected,
        request_id,
    })
}

pub fn parse_version_rsp(bytes: &[u8]) -> Result<VersionRsp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        VERSION_RSP_LEN,
        MessageRevision::Version,
        MessageKind::Response,
        VERSION_RSP_LEN as u32,
    )?;
    Ok(VersionRsp {
        request_id,
        status: read_u32(rest, 0),
        major: read_u32(rest, 4),
        minor: read_u32(rest, 8),
        version: read_cstring(&bytes[VERSION_STRING_OFF..VERSION_RSP_LEN]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;
    use fake::{Fake, Faker};

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn set_mode_req_is_twenty_four_bytes_with_service_mode() {
        let request_id: u32 = Faker.fake();
        let service_mode = if Faker.fake::<bool>() {
            SERVICE_MODE_USB
        } else {
            SERVICE_MODE_WIFI
        };
        let bytes = encode_set_mode_req(SetModeReq {
            request_id,
            service_mode,
        });
        assert_eq!(bytes.len(), 0x18);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 1);
        assert_eq!(le_u32(&bytes, 8), 0x18);
        assert_eq!(le_u32(&bytes, 12), 1);
        assert_eq!(le_u32(&bytes, 16), request_id);
        assert_eq!(le_u32(&bytes, 20), service_mode);
        assert_eq!(
            parse_set_mode_req(&bytes).expect("parse"),
            SetModeReq {
                request_id,
                service_mode
            }
        );
    }

    #[test]
    fn set_mode_rsp_carries_request_id_and_status() {
        let request_id: u32 = Faker.fake();
        let status: u32 = Faker.fake();
        let bytes = encode_status_rsp(StatusRsp {
            revision: MessageRevision::SetMode,
            request_id,
            status,
        });
        assert_eq!(bytes.len(), 0x18);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 1);
        assert_eq!(le_u32(&bytes, 8), 0x18);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), request_id);
        assert_eq!(le_u32(&bytes, 20), status);
        assert_eq!(
            parse_status_rsp(&bytes, MessageRevision::SetMode).expect("parse"),
            StatusRsp {
                revision: MessageRevision::SetMode,
                request_id,
                status
            }
        );
    }

    #[test]
    fn parse_set_mode_req_rejects_truncated_buffer() {
        let got = 7usize;
        let err = parse_set_mode_req(&[0u8; 7]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: SET_MODE_REQ_LEN
            }
        );
    }

    #[test]
    fn version_rsp_is_ninety_six_bytes_with_major_minor_and_string() {
        let request_id: u32 = Faker.fake();
        let status: u32 = Faker.fake();
        let major: u32 = (1..10).fake();
        let minor: u32 = (0..20).fake();
        let version = format!("connlib-{major}.{minor}");
        let bytes = encode_version_rsp(&VersionRsp {
            request_id,
            status,
            major,
            minor,
            version: version.clone(),
        });
        assert_eq!(bytes.len(), 0x60);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 2);
        assert_eq!(le_u32(&bytes, 8), 0x60);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), request_id);
        assert_eq!(le_u32(&bytes, 20), status);
        assert_eq!(le_u32(&bytes, 24), major);
        assert_eq!(le_u32(&bytes, 28), minor);
        let cstr = bytes[32..].split(|b| *b == 0).next().unwrap();
        assert_eq!(cstr, version.as_bytes());
        assert_eq!(
            parse_version_rsp(&bytes).expect("parse"),
            VersionRsp {
                request_id,
                status,
                major,
                minor,
                version
            }
        );
    }

    #[test]
    fn parse_version_rsp_rejects_truncated_buffer() {
        let got = 20usize;
        let err = parse_version_rsp(&[0u8; 20]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: VERSION_RSP_LEN
            }
        );
    }

    #[test]
    fn keep_alive_and_device_scan_share_twenty_byte_id_request() {
        let request_id: u32 = Faker.fake();
        for (revision, wire) in [
            (MessageRevision::KeepAlive, 10u32),
            (MessageRevision::DeviceScan, 6u32),
            (MessageRevision::Version, 2u32),
        ] {
            let bytes = encode_id_req(IdReq {
                revision,
                request_id,
            });
            assert_eq!(bytes.len(), 0x14, "{revision:?}");
            assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
            assert_eq!(le_u32(&bytes, 4), wire);
            assert_eq!(le_u32(&bytes, 8), 0x14);
            assert_eq!(le_u32(&bytes, 12), 1);
            assert_eq!(le_u32(&bytes, 16), request_id);
            assert_eq!(
                parse_id_req(&bytes, revision).expect("parse"),
                IdReq {
                    revision,
                    request_id
                }
            );
        }
    }

    #[test]
    fn keep_alive_and_device_scan_status_rsp_roundtrip() {
        let request_id: u32 = Faker.fake();
        let status: u32 = Faker.fake();
        for (revision, wire) in [
            (MessageRevision::KeepAlive, 10u32),
            (MessageRevision::DeviceScan, 6u32),
        ] {
            let bytes = encode_status_rsp(StatusRsp {
                revision,
                request_id,
                status,
            });
            assert_eq!(le_u32(&bytes, 4), wire);
            assert_eq!(le_u32(&bytes, 8), 0x18);
            assert_eq!(le_u32(&bytes, 12), 2);
            assert_eq!(
                parse_status_rsp(&bytes, revision).expect("parse"),
                StatusRsp {
                    revision,
                    request_id,
                    status
                }
            );
        }
    }
}
