//! `Connsvc_USB_DeviceInitiate` attach sequence over an injectable transport.
//!
//! Evidence: `ss_conn_service2` `Connsvc_USB_DeviceInitiate` (`0x10002dd…`):
//! get protocol version → get device info → send hostattach → exchange
//! configuration → run keepalive. This slice sends Version, DeviceInfo and
//! HostAttached (request ids 1..3).

use crate::bulk_reply::format_bulk_version_rsp;
use crate::codec::{encode_id_req, parse_status_rsp, parse_version_rsp, IdReq, VersionRsp};
use crate::device_info::{format_device_info_rsp, parse_device_info_rsp, DeviceInfoRsp};
use crate::handshake::{ConnTransport, HandshakeError};
use crate::message::MessageRevision;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachInfo {
    pub version: VersionRsp,
    pub device_info: DeviceInfoRsp,
    pub host_attached_status: u32,
}

pub fn attach<T: ConnTransport>(transport: &mut T) -> Result<AttachInfo, HandshakeError> {
    let version = version_step(transport)?;
    let device_info = device_info_step(transport)?;
    let host_attached_status = host_attached_step(transport)?;
    Ok(AttachInfo {
        version,
        device_info,
        host_attached_status,
    })
}

fn version_step<T: ConnTransport>(transport: &mut T) -> Result<VersionRsp, HandshakeError> {
    let bytes = exchange(transport, MessageRevision::Version, 1)?;
    parse_version_rsp(&bytes).map_err(HandshakeError::Codec)
}

fn device_info_step<T: ConnTransport>(transport: &mut T) -> Result<DeviceInfoRsp, HandshakeError> {
    let bytes = exchange(transport, MessageRevision::DeviceInfo, 2)?;
    parse_device_info_rsp(&bytes).map_err(HandshakeError::Codec)
}

fn host_attached_step<T: ConnTransport>(transport: &mut T) -> Result<u32, HandshakeError> {
    let bytes = exchange(transport, MessageRevision::HostAttached, 3)?;
    let rsp =
        parse_status_rsp(&bytes, MessageRevision::HostAttached).map_err(HandshakeError::Codec)?;
    Ok(rsp.status)
}

fn exchange<T: ConnTransport>(
    transport: &mut T,
    revision: MessageRevision,
    request_id: u32,
) -> Result<Vec<u8>, HandshakeError> {
    transport.send(&encode_id_req(IdReq {
        revision,
        request_id,
    }))?;
    transport.recv()
}

pub fn format_attach_report(info: &AttachInfo) -> String {
    format!(
        "{}\n{}\nhost attached status={}",
        format_bulk_version_rsp(&info.version),
        format_device_info_rsp(&info.device_info),
        info.host_attached_status
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_status_rsp, encode_version_rsp, CodecError, StatusRsp, VersionRsp};
    use crate::device_info::{encode_device_info_rsp, DeviceInfoRsp};
    use crate::handshake::HandshakeError;
    use crate::header::ConnStackHeader;
    use crate::message::MessageRevision;
    use crate::usb_xfer::FakeBulk;
    use fake::Fake;

    fn version_rsp() -> VersionRsp {
        VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 0,
            version: "2.17.2.0".into(),
        }
    }

    fn device_info_rsp() -> DeviceInfoRsp {
        DeviceInfoRsp {
            request_id: 2,
            status: 0,
            suid: "R58M12345".into(),
            model: "SM-G9650".into(),
            daemon_file_version: "2.17.2.0".into(),
        }
    }

    fn attach_replies(host_status: u32) -> Vec<Vec<u8>> {
        vec![
            encode_version_rsp(&version_rsp()).to_vec(),
            encode_device_info_rsp(&device_info_rsp()).to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::HostAttached,
                request_id: 3,
                status: host_status,
            })
            .to_vec(),
        ]
    }

    #[test]
    fn attach_exchanges_version_device_info_and_host_attached() {
        let mut bulk = FakeBulk::new(attach_replies(0));

        let info = attach(&mut bulk).expect("attach");

        assert_eq!(info.version, version_rsp());
        assert_eq!(info.device_info, device_info_rsp());
        assert_eq!(info.host_attached_status, 0);
        assert_eq!(bulk.sent().len(), 3);
        let revisions: Vec<MessageRevision> = bulk
            .sent()
            .iter()
            .map(|bytes| ConnStackHeader::parse(bytes).expect("header").revision)
            .collect();
        assert_eq!(
            revisions,
            [
                MessageRevision::Version,
                MessageRevision::DeviceInfo,
                MessageRevision::HostAttached
            ]
        );
    }

    #[test]
    fn attach_reports_nonzero_host_attached_status() {
        let status: u32 = (1..1000).fake();
        let mut bulk = FakeBulk::new(attach_replies(status));

        let info = attach(&mut bulk).expect("attach");

        assert_eq!(info.host_attached_status, status);
    }

    #[test]
    fn attach_aborts_when_device_info_reply_is_wrong() {
        let replies = vec![
            encode_version_rsp(&version_rsp()).to_vec(),
            encode_version_rsp(&version_rsp()).to_vec(),
        ];
        let mut bulk = FakeBulk::new(replies);

        let err = attach(&mut bulk).expect_err("wrong device info");

        assert_eq!(
            err,
            HandshakeError::Codec(CodecError::Truncated {
                got: 0x60,
                expected: 0xd8
            })
        );
    }

    #[test]
    fn format_attach_report_prints_version_device_info_and_host_attached_status() {
        let info = AttachInfo {
            version: version_rsp(),
            device_info: device_info_rsp(),
            host_attached_status: 0,
        };
        let report = format_attach_report(&info);
        assert_eq!(
            report,
            "bulk version status=0 major=2 minor=0 version=2.17.2.0\n\
             device info status=0 model=SM-G9650 suid=R58M12345 daemon=2.17.2.0\n\
             host attached status=0"
        );
    }
}
