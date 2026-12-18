//! ConnProt send/recv on a claimed conn_gadget bulk pair.

use nusb::transfer::{RequestBuffer, TransferError};
use nusb::Interface;

use crate::codec::{parse_version_rsp, CodecError, VersionRsp};
use crate::handshake::{ConnTransport, FakeTransport, HandshakeError};
use crate::usb_bulk::GadgetBulk;
use crate::usb_frame::{parse_usb_frame, UsbFrameError, UsbGadgetFrame};

/// Default `Settings.UsbGadgetTransferSize` from `ss_conn_service2` (4 KB).
/// nusb bulk IN length must be a multiple of wMaxPacketSize (512 on the S9+).
pub const GADGET_TRANSFER_SIZE: usize = 4096;

pub fn format_bulk_reply(frame: &UsbGadgetFrame) -> String {
    format!(
        "bulk rsp revision={} length={} kind={}",
        frame.message_id.to_u32(),
        frame.message_length,
        frame.message_type.to_u32()
    )
}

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

pub struct NusbBulkTransport {
    interface: Interface,
    bulk_out: u8,
    bulk_in: u8,
}

impl NusbBulkTransport {
    pub fn new(interface: Interface, bulk: GadgetBulk) -> Self {
        Self {
            interface,
            bulk_out: bulk.bulk_out,
            bulk_in: bulk.bulk_in,
        }
    }
}

fn usb_transport_error(err: TransferError) -> HandshakeError {
    HandshakeError::Transport {
        detail: format!("USB bulk transfer: {err}"),
    }
}

fn require_full_out(actual: usize, expected: usize) -> Result<(), HandshakeError> {
    if actual != expected {
        return Err(HandshakeError::Transport {
            detail: format!("bulk OUT wrote {actual} of {expected} bytes"),
        });
    }
    Ok(())
}

impl ConnTransport for NusbBulkTransport {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        let transfer = self.interface.bulk_out(self.bulk_out, bytes.to_vec());
        let sent = pollster::block_on(transfer)
            .into_result()
            .map_err(usb_transport_error)?;
        require_full_out(sent.actual_length(), bytes.len())
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        let buffer = RequestBuffer::new(GADGET_TRANSFER_SIZE);
        let transfer = self.interface.bulk_in(self.bulk_in, buffer);
        pollster::block_on(transfer)
            .into_result()
            .map_err(usb_transport_error)
    }
}

pub struct FakeBulk {
    inner: FakeTransport,
}

impl FakeBulk {
    pub fn new(inbound: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            inner: FakeTransport::new(inbound),
        }
    }

    pub fn sent(&self) -> &[Vec<u8>] {
        self.inner.sent()
    }
}

impl ConnTransport for FakeBulk {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        self.inner.send(bytes)
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        self.inner.recv()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_status_rsp, encode_version_rsp, StatusRsp, SERVICE_MODE_USB};
    use crate::connect::{encode_connect_rsp, ConnectRsp};
    use crate::device_add::{encode_device_add_ind, DeviceAddInd};
    use crate::handshake::{handshake, HandshakeConfig};
    use crate::message::{encode_version_req, MessageRevision};
    use fake::{Fake, Faker};

    #[test]
    fn fake_bulk_roundtrips_version_req_frame() {
        let request_id: u32 = Faker.fake();
        let req = encode_version_req(request_id);
        let rsp = encode_version_rsp(&VersionRsp {
            request_id,
            status: 0,
            major: 2,
            minor: 4,
            version: "2.4.0.21".into(),
        })
        .to_vec();
        let mut bulk = FakeBulk::new([rsp.clone()]);
        crate::handshake::ConnTransport::send(&mut bulk, &req).expect("send");
        assert_eq!(bulk.sent(), &[req.to_vec()]);
        let got = crate::handshake::ConnTransport::recv(&mut bulk).expect("recv");
        assert_eq!(got, rsp);
        let frame = parse_usb_frame(&req).expect("frame");
        assert_eq!(frame.message_id, crate::message::MessageRevision::Version);
        let parsed = parse_version_rsp(&got).expect("version");
        assert_eq!(parsed.request_id, request_id);
    }

    #[test]
    fn gadget_transfer_size_is_four_kilobytes() {
        assert_eq!(GADGET_TRANSFER_SIZE, 4096);
        assert_eq!(GADGET_TRANSFER_SIZE % 512, 0);
    }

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

    #[test]
    fn nusb_transfer_error_becomes_transport_detail() {
        let err = usb_transport_error(TransferError::Stall);
        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: "USB bulk transfer: endpoint STALL condition".into()
            }
        );
    }

    #[test]
    fn short_bulk_out_write_becomes_transport_detail() {
        let err = require_full_out(3, 20).expect_err("short write");
        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: "bulk OUT wrote 3 of 20 bytes".into()
            }
        );
        assert_eq!(require_full_out(20, 20), Ok(()));
    }

    fn fake_ascii(len: usize) -> String {
        (0..len)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect()
    }

    fn fake_device_add_ind() -> Vec<u8> {
        encode_device_add_ind(&DeviceAddInd {
            slot_a: fake_ascii(4),
            slot_b: fake_ascii(4),
            slot_c: fake_ascii(4),
            vid: 0x04e8,
            pid: 0x6860,
            serial: fake_ascii(8),
            extra: [0; 5],
        })
        .to_vec()
    }

    fn fake_handshake_cfg() -> HandshakeConfig {
        HandshakeConfig {
            service_mode: SERVICE_MODE_USB,
            set_mode_id: Faker.fake(),
            version_id: Faker.fake(),
            device_scan_id: Faker.fake(),
            connect_id: Faker.fake(),
            keep_alive_id: Faker.fake(),
            cfg_id: Faker.fake(),
            ip: "192.168.0.1".into(),
            port: (1..65535).fake(),
        }
    }

    fn handshake_replies(cfg: &HandshakeConfig) -> Vec<Vec<u8>> {
        vec![
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::SetMode,
                request_id: cfg.set_mode_id,
                status: 0,
            })
            .to_vec(),
            encode_version_rsp(&VersionRsp {
                request_id: cfg.version_id,
                status: 0,
                major: 2,
                minor: 4,
                version: "2.4.0.21".into(),
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::DeviceScan,
                request_id: cfg.device_scan_id,
                status: 0,
            })
            .to_vec(),
            fake_device_add_ind(),
            encode_connect_rsp(&ConnectRsp {
                request_id: cfg.connect_id,
                status: 0,
                result: 0,
                cfg_id: cfg.cfg_id,
                ip: cfg.ip.clone(),
                port: cfg.port,
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::KeepAlive,
                request_id: cfg.keep_alive_id,
                status: 0,
            })
            .to_vec(),
        ]
    }

    #[test]
    fn handshake_runs_over_fake_bulk() {
        let cfg = fake_handshake_cfg();
        let mut bulk = FakeBulk::new(handshake_replies(&cfg));

        handshake(&mut bulk, &cfg).expect("handshake over FakeBulk");

        assert_eq!(bulk.sent().len(), 5);
        let version_req =
            crate::codec::parse_id_req(&bulk.sent()[1], MessageRevision::Version).expect("req");
        assert_eq!(version_req.request_id, cfg.version_id);
    }
}
