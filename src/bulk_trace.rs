//! Trace dos frames ConnProt tx/rx sobre qualquer `ConnTransport`.

use crate::handshake::{ConnTransport, HandshakeError};
use crate::usb_frame::{parse_usb_frame, UsbGadgetFrame};

pub fn format_bulk_frame(direction: &str, frame: &UsbGadgetFrame) -> String {
    format!(
        "bulk {direction} revision={} length={} kind={}",
        frame.message_id.to_u32(),
        frame.message_length,
        frame.message_type.to_u32()
    )
}

pub struct RecordedTransport<T: ConnTransport> {
    inner: T,
    transcript: Vec<String>,
}

impl<T: ConnTransport> RecordedTransport<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            transcript: Vec::new(),
        }
    }

    pub fn transcript(&self) -> &[String] {
        &self.transcript
    }

    fn record(&mut self, direction: &str, bytes: &[u8]) {
        match parse_usb_frame(bytes) {
            Ok(frame) => self.transcript.push(format_bulk_frame(direction, &frame)),
            Err(err) => self
                .transcript
                .push(format!("bulk {direction} raw len={} ({err})", bytes.len())),
        }
    }
}

impl<T: ConnTransport> ConnTransport for RecordedTransport<T> {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        self.record("tx", bytes);
        self.inner.send(bytes)
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        let result = self.inner.recv();
        match &result {
            Ok(bytes) => self.record("rx", bytes),
            Err(err) => self.transcript.push(format!("bulk rx error: {err}")),
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_version_rsp, VersionRsp};
    use crate::handshake::FakeTransport;
    use crate::message::encode_version_req;
    use fake::{Fake, Faker};

    #[test]
    fn recorded_transport_logs_tx_and_rx_frames() {
        let req = encode_version_req(Faker.fake());
        let rsp = encode_version_rsp(&VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 0,
            version: "2.17.2.0".into(),
        });
        let mut traced = RecordedTransport::new(FakeTransport::new([rsp.to_vec()]));

        traced.send(&req).expect("send");
        let got = traced.recv().expect("recv");

        assert_eq!(got, rsp.to_vec());
        let expected: Vec<String> = vec![
            "bulk tx revision=2 length=20 kind=1".into(),
            "bulk rx revision=2 length=96 kind=2".into(),
        ];
        assert_eq!(traced.transcript(), expected.as_slice());
    }

    #[test]
    fn recorded_transport_logs_recv_error() {
        let mut traced = RecordedTransport::new(FakeTransport::new(Vec::new()));

        let err = traced.recv().expect_err("no reply");

        assert_eq!(err, HandshakeError::NoReply);
        assert_eq!(traced.transcript().len(), 1);
        assert_eq!(
            traced.transcript()[0],
            "bulk rx error: ConnProt handshake got no reply from transport"
        );
    }

    #[test]
    fn recorded_transport_notes_unparsed_raw_frames() {
        let mut traced = RecordedTransport::new(FakeTransport::new(Vec::new()));
        let raw = [1u8, 2, 3];

        traced.send(&raw).expect("send");

        assert_eq!(
            traced.transcript()[0],
            format!(
                "bulk tx raw len=3 ({})",
                parse_usb_frame(&raw).expect_err("raw")
            )
        );
    }
}
