//! Parse e formatação de respostas ConnProt recebidas no bulk USB.

use crate::codec::{parse_version_rsp, CodecError, VersionRsp};
use crate::usb_frame::{parse_usb_frame, UsbFrameError, UsbGadgetFrame};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkReplyError {
    Frame(UsbFrameError),
    Codec(CodecError),
}

impl std::fmt::Display for BulkReplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "bulk reply frame: {err}"),
            Self::Codec(err) => write!(f, "bulk reply codec: {err}"),
        }
    }
}

pub fn parse_bulk_version_reply(bytes: &[u8]) -> Result<VersionRsp, BulkReplyError> {
    parse_usb_frame(bytes).map_err(BulkReplyError::Frame)?;
    parse_version_rsp(bytes).map_err(BulkReplyError::Codec)
}

pub fn format_bulk_version_rsp(rsp: &VersionRsp) -> String {
    format!(
        "bulk version status={} major={} minor={} version={}",
        rsp.status, rsp.major, rsp.minor, rsp.version
    )
}

pub fn format_bulk_reply(frame: &UsbGadgetFrame) -> String {
    crate::bulk_trace::format_bulk_frame("rsp", frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_version_rsp;
    use crate::message::MessageRevision;
    use fake::{Fake, Faker};

    #[test]
    fn format_bulk_reply_prints_revision_length_and_kind() {
        let request_id: u32 = Faker.fake();
        let rsp = encode_version_rsp(&VersionRsp {
            request_id,
            status: 0,
            major: 2,
            minor: 4,
            version: "2.4.0.21".into(),
        });
        let frame = parse_usb_frame(&rsp).expect("frame");
        let line = format_bulk_reply(&frame);
        assert_eq!(
            line,
            format!(
                "bulk rsp revision={} length={} kind={}",
                frame.message_id.to_u32(),
                frame.message_length,
                frame.message_type.to_u32()
            )
        );
    }

    #[test]
    fn parse_bulk_version_reply_returns_version_rsp() {
        let rsp = VersionRsp {
            request_id: Faker.fake(),
            status: 0,
            major: (0..16).fake::<u32>(),
            minor: (0..16).fake::<u32>(),
            version: "2.4.0.21".into(),
        };
        let bytes = encode_version_rsp(&rsp);
        let parsed = parse_bulk_version_reply(&bytes).expect("version rsp");
        assert_eq!(parsed, rsp);
    }

    #[test]
    fn parse_bulk_version_reply_rejects_short_frame() {
        let bytes = [0u8; 7];
        let err = parse_bulk_version_reply(&bytes).expect_err("short frame");
        assert_eq!(
            err,
            BulkReplyError::Frame(UsbFrameError::Truncated {
                got: 7,
                expected: crate::header::HEADER_LEN
            })
        );
    }

    #[test]
    fn parse_bulk_version_reply_rejects_non_version_message() {
        let mut bytes = encode_version_rsp(&VersionRsp {
            request_id: Faker.fake(),
            status: 0,
            major: 2,
            minor: 4,
            version: "2.4.0.21".into(),
        });
        bytes[4..8].copy_from_slice(&MessageRevision::SetMode.to_u32().to_le_bytes());
        let err = parse_bulk_version_reply(&bytes).expect_err("wrong revision");
        assert_eq!(
            err,
            BulkReplyError::Codec(CodecError::WrongRevision {
                got: MessageRevision::SetMode.to_u32(),
                expected: MessageRevision::Version.to_u32()
            })
        );
    }

    #[test]
    fn format_bulk_version_rsp_prints_status_major_minor_and_version() {
        let rsp = VersionRsp {
            request_id: Faker.fake(),
            status: (0..100).fake::<u32>(),
            major: (0..16).fake::<u32>(),
            minor: (0..16).fake::<u32>(),
            version: "2.4.0.21".into(),
        };
        assert_eq!(
            format_bulk_version_rsp(&rsp),
            format!(
                "bulk version status={} major={} minor={} version=2.4.0.21",
                rsp.status, rsp.major, rsp.minor
            )
        );
    }
}
