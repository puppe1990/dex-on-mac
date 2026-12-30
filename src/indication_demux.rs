//! Drops asynchronous `DeviceAttachInd` frames that the phone queues on bulk IN.
//!
//! The gadget bulk pair has no channel: the phone pushes DeviceAttachInd
//! (rev 13, 0x10 bytes, kind 3) without a request, so the next `recv()` of any
//! exchange can read it instead of the expected reply.

use crate::device_attach::is_device_attach_ind;
use crate::handshake::{ConnTransport, HandshakeError};

const MAX_SKIPPED_DEVICE_ATTACH: u32 = 16;

pub struct DeviceAttachDemux<T> {
    inner: T,
    skipped: u32,
}

impl<T> DeviceAttachDemux<T> {
    pub fn new(inner: T) -> Self {
        Self { inner, skipped: 0 }
    }

    pub fn skipped(&self) -> u32 {
        self.skipped
    }

    pub fn inner(&self) -> &T {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: ConnTransport> ConnTransport for DeviceAttachDemux<T> {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        self.inner.send(bytes)
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        for _ in 0..MAX_SKIPPED_DEVICE_ATTACH {
            let bytes = self.inner.recv()?;
            if is_device_attach_ind(&bytes) {
                self.skipped += 1;
                continue;
            }
            return Ok(bytes);
        }
        Err(HandshakeError::Transport {
            detail: format!(
                "more than {MAX_SKIPPED_DEVICE_ATTACH} DeviceAttachInd frames in a row"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_version_rsp, VersionRsp};
    use crate::device_attach::encode_device_attach_ind;
    use crate::handshake::FakeTransport;

    fn version_reply() -> Vec<u8> {
        encode_version_rsp(&VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 0,
            version: "2.17.2.0".into(),
        })
        .to_vec()
    }

    #[test]
    fn recv_skips_queued_device_attach_and_returns_next_frame() {
        let attached = encode_device_attach_ind().to_vec();
        let reply = version_reply();
        let mut demux =
            DeviceAttachDemux::new(FakeTransport::new([attached.clone(), reply.clone()]));

        let got = demux.recv().expect("reply");

        assert_eq!(got, reply);
        assert_eq!(demux.skipped(), 1);
    }

    #[test]
    fn recv_skips_several_queued_device_attach_frames() {
        let attached = encode_device_attach_ind().to_vec();
        let reply = version_reply();
        let mut demux = DeviceAttachDemux::new(FakeTransport::new([
            attached.clone(),
            attached.clone(),
            attached,
            reply.clone(),
        ]));

        assert_eq!(demux.recv().expect("reply"), reply);
        assert_eq!(demux.skipped(), 3);
    }

    #[test]
    fn recv_passes_non_matching_sixteen_byte_frames_through() {
        let mut other = encode_device_attach_ind().to_vec();
        other[4..8].copy_from_slice(&12u32.to_le_bytes());
        let mut demux = DeviceAttachDemux::new(FakeTransport::new([other.clone()]));

        assert_eq!(demux.recv().expect("pass through"), other);
        assert_eq!(demux.skipped(), 0);
    }

    #[test]
    fn recv_gives_up_after_sixteen_skips() {
        let attached = encode_device_attach_ind().to_vec();
        let inbound: Vec<Vec<u8>> = (0..17).map(|_| attached.clone()).collect();
        let mut demux = DeviceAttachDemux::new(FakeTransport::new(inbound));

        let err = demux.recv().expect_err("too many");

        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: "more than 16 DeviceAttachInd frames in a row".into()
            }
        );
        assert_eq!(demux.skipped(), 16);
    }

    #[test]
    fn send_delegates_and_inner_keeps_the_sent_frames() {
        let mut demux = DeviceAttachDemux::new(FakeTransport::new([]));

        demux.send(b"hello").expect("send");

        assert_eq!(demux.inner().sent(), &[b"hello".to_vec()]);
        assert_eq!(demux.into_inner().sent().len(), 1);
    }
}
