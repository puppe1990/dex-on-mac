//! ConnProt handshake over an injectable transport.
//!
//! Sequence: SetMode → Version → DeviceScan → DeviceAddInd → Connect → KeepAlive.

use std::collections::VecDeque;

use crate::codec::{encode_set_mode_req, parse_status_rsp, CodecError, SetModeReq};
use crate::message::MessageRevision;

pub trait ConnTransport {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError>;
    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError>;
}

pub struct FakeTransport {
    inbound: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

impl FakeTransport {
    pub fn new(inbound: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            inbound: inbound.into_iter().collect(),
            sent: Vec::new(),
        }
    }

    pub fn sent(&self) -> &[Vec<u8>] {
        &self.sent
    }
}

impl ConnTransport for FakeTransport {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        self.sent.push(bytes.to_vec());
        Ok(())
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        self.inbound.pop_front().ok_or(HandshakeError::NoReply)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    NoReply,
    Codec(CodecError),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReply => write!(f, "ConnProt handshake got no reply from transport"),
            Self::Codec(err) => write!(f, "ConnProt handshake codec: {err}"),
        }
    }
}

pub struct HandshakeConfig {
    pub service_mode: u32,
    pub set_mode_id: u32,
}

pub fn handshake<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    set_mode(transport, cfg)
}

fn set_mode<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    let req = SetModeReq {
        request_id: cfg.set_mode_id,
        service_mode: cfg.service_mode,
    };
    transport.send(&encode_set_mode_req(req))?;
    let bytes = transport.recv()?;
    parse_status_rsp(&bytes, MessageRevision::SetMode).map_err(HandshakeError::Codec)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{
        encode_status_rsp, parse_set_mode_req, SetModeReq, StatusRsp, SERVICE_MODE_USB,
    };
    use crate::message::MessageRevision;
    use fake::{Fake, Faker};

    #[test]
    fn handshake_sends_set_mode_req_and_reads_status_rsp() {
        let request_id: u32 = Faker.fake();
        let rsp = encode_status_rsp(StatusRsp {
            revision: MessageRevision::SetMode,
            request_id,
            status: 0,
        });
        let mut transport = FakeTransport::new([rsp.to_vec()]);
        let cfg = HandshakeConfig {
            service_mode: SERVICE_MODE_USB,
            set_mode_id: request_id,
        };

        handshake(&mut transport, &cfg).expect("set mode");

        let sent = parse_set_mode_req(&transport.sent()[0]).expect("req");
        assert_eq!(
            sent,
            SetModeReq {
                request_id,
                service_mode: SERVICE_MODE_USB
            }
        );
    }
}
