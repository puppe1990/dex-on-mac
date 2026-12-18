//! ConnProt send/recv on a claimed conn_gadget bulk pair.

use crate::handshake::{ConnTransport, FakeTransport, HandshakeError};
use crate::usb_frame::UsbGadgetFrame;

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
    use crate::codec::{encode_version_rsp, parse_version_rsp, VersionRsp};
    use crate::message::encode_version_req;
    use crate::usb_frame::parse_usb_frame;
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
}
