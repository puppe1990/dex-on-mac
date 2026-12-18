//! ConnProt handshake over an injectable transport.
//!
//! Sequence: SetMode → Version → DeviceScan → DeviceAddInd → Connect → KeepAlive.

use std::collections::VecDeque;

use crate::codec::{
    encode_id_req, encode_set_mode_req, parse_status_rsp, parse_version_rsp, CodecError, IdReq,
    SetModeReq,
};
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
    pub version_id: u32,
}

pub fn handshake<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    set_mode(transport, cfg)?;
    version_exchange(transport, cfg)?;
    Ok(())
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

fn version_exchange<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    let req = IdReq {
        revision: MessageRevision::Version,
        request_id: cfg.version_id,
    };
    transport.send(&encode_id_req(req))?;
    let bytes = transport.recv()?;
    parse_version_rsp(&bytes).map_err(HandshakeError::Codec)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{
        encode_status_rsp, encode_version_rsp, parse_id_req, parse_set_mode_req, SetModeReq,
        StatusRsp, VersionRsp, SERVICE_MODE_USB,
    };
    use crate::message::MessageRevision;
    use fake::{Fake, Faker};

    fn set_mode_rsp(request_id: u32) -> Vec<u8> {
        encode_status_rsp(StatusRsp {
            revision: MessageRevision::SetMode,
            request_id,
            status: 0,
        })
        .to_vec()
    }

    fn version_rsp(request_id: u32) -> Vec<u8> {
        encode_version_rsp(&VersionRsp {
            request_id,
            status: 0,
            major: 2,
            minor: 4,
            version: "2.4.0.21".into(),
        })
        .to_vec()
    }

    #[test]
    fn handshake_sends_set_mode_req_and_reads_status_rsp() {
        let request_id: u32 = Faker.fake();
        let version_id: u32 = Faker.fake();
        let mut transport = FakeTransport::new([set_mode_rsp(request_id), version_rsp(version_id)]);
        let cfg = HandshakeConfig {
            service_mode: SERVICE_MODE_USB,
            set_mode_id: request_id,
            version_id,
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

    #[test]
    fn handshake_sends_version_req_after_set_mode() {
        let set_mode_id: u32 = Faker.fake();
        let version_id: u32 = Faker.fake();
        let mut transport =
            FakeTransport::new([set_mode_rsp(set_mode_id), version_rsp(version_id)]);
        let cfg = HandshakeConfig {
            service_mode: SERVICE_MODE_USB,
            set_mode_id,
            version_id,
        };

        handshake(&mut transport, &cfg).expect("version");

        assert_eq!(transport.sent().len(), 2);
        let sent = parse_id_req(&transport.sent()[1], MessageRevision::Version).expect("req");
        assert_eq!(sent.request_id, version_id);
    }
}
