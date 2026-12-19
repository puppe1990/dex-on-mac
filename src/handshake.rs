//! ConnProt handshake over an injectable transport.
//!
//! Sequence: SetMode → Version → DeviceScan → DeviceAddInd → Connect → KeepAlive.

use std::collections::VecDeque;

use crate::codec::{
    encode_id_req, encode_set_mode_req, parse_status_rsp, parse_version_rsp, CodecError, IdReq,
    SetModeReq,
};
use crate::connect::{encode_connect_req, parse_connect_rsp, ConnectReq};
use crate::device_add::parse_device_add_ind;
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
    ConnectFailed { status: u32 },
    Transport { detail: String },
    ExchangeFailed { status: u32 },
    ActivateFailed { status: u32 },
    KeepAliveFailed { status: u32 },
    ConnectionOpenFailed { status: u32 },
    DataFailed { status: u32 },
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReply => write!(f, "ConnProt handshake got no reply from transport"),
            Self::Codec(err) => write!(f, "ConnProt handshake codec: {err}"),
            Self::ConnectFailed { status } => {
                write!(f, "ConnProt handshake ConnectRsp status {status} abortou")
            }
            Self::Transport { detail } => {
                write!(f, "ConnProt handshake transport: {detail}")
            }
            Self::ExchangeFailed { status } => {
                write!(f, "ConnProt ExchangeConfigRsp status {status} abortou")
            }
            Self::ActivateFailed { status } => {
                write!(f, "ConnProt ActivateConfigRsp status {status} abortou")
            }
            Self::KeepAliveFailed { status } => {
                write!(f, "ConnProt KeepAliveRsp status {status} abortou")
            }
            Self::ConnectionOpenFailed { status } => {
                write!(f, "ConnProt ConnectionOpenRsp status {status} abortou")
            }
            Self::DataFailed { status } => {
                write!(f, "ConnProt DataResp status {status} abortou")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeConfig {
    pub service_mode: u32,
    pub set_mode_id: u32,
    pub version_id: u32,
    pub device_scan_id: u32,
    pub connect_id: u32,
    pub keep_alive_id: u32,
    pub cfg_id: u32,
    pub ip: String,
    pub port: u32,
}

pub fn handshake<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    set_mode(transport, cfg)?;
    version_exchange(transport, cfg)?;
    scan_device(transport, cfg)?;
    connect_device(transport, cfg)?;
    keep_alive(transport, cfg)?;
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

fn scan_device<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    let req = IdReq {
        revision: MessageRevision::DeviceScan,
        request_id: cfg.device_scan_id,
    };
    transport.send(&encode_id_req(req))?;
    let status = transport.recv()?;
    parse_status_rsp(&status, MessageRevision::DeviceScan).map_err(HandshakeError::Codec)?;
    let indication = transport.recv()?;
    parse_device_add_ind(&indication).map_err(HandshakeError::Codec)?;
    Ok(())
}

fn connect_device<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    let req = ConnectReq {
        request_id: cfg.connect_id,
        cfg_id: cfg.cfg_id,
        ip: cfg.ip.clone(),
        port: cfg.port,
    };
    transport.send(&encode_connect_req(&req))?;
    let bytes = transport.recv()?;
    let rsp = parse_connect_rsp(&bytes).map_err(HandshakeError::Codec)?;
    if rsp.status != 0 {
        return Err(HandshakeError::ConnectFailed { status: rsp.status });
    }
    Ok(())
}

fn keep_alive<T: ConnTransport>(
    transport: &mut T,
    cfg: &HandshakeConfig,
) -> Result<(), HandshakeError> {
    let req = IdReq {
        revision: MessageRevision::KeepAlive,
        request_id: cfg.keep_alive_id,
    };
    transport.send(&encode_id_req(req))?;
    let bytes = transport.recv()?;
    parse_status_rsp(&bytes, MessageRevision::KeepAlive).map_err(HandshakeError::Codec)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{
        encode_status_rsp, encode_version_rsp, parse_id_req, parse_set_mode_req, SetModeReq,
        StatusRsp, VersionRsp, SERVICE_MODE_USB,
    };
    use crate::connect::{encode_connect_rsp, parse_connect_req, ConnectRsp};
    use crate::device_add::{encode_device_add_ind, DeviceAddInd};
    use crate::message::MessageRevision;
    use fake::{Fake, Faker};

    fn status_bytes(revision: MessageRevision, request_id: u32) -> Vec<u8> {
        encode_status_rsp(StatusRsp {
            revision,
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

    fn fake_ascii(len: usize) -> String {
        (0..len)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect()
    }

    fn fake_device() -> DeviceAddInd {
        DeviceAddInd {
            slot_a: fake_ascii(4),
            slot_b: fake_ascii(4),
            slot_c: fake_ascii(4),
            vid: 0x04e8,
            pid: 0x6860,
            serial: fake_ascii(8),
            extra: [0; 5],
        }
    }

    fn fake_ipv4() -> String {
        format!(
            "{}.{}.{}.{}",
            Faker.fake::<u8>(),
            Faker.fake::<u8>(),
            Faker.fake::<u8>(),
            Faker.fake::<u8>()
        )
    }

    fn fake_cfg() -> HandshakeConfig {
        HandshakeConfig {
            service_mode: SERVICE_MODE_USB,
            set_mode_id: Faker.fake(),
            version_id: Faker.fake(),
            device_scan_id: Faker.fake(),
            connect_id: Faker.fake(),
            keep_alive_id: Faker.fake(),
            cfg_id: Faker.fake(),
            ip: fake_ipv4(),
            port: (1..65535).fake(),
        }
    }

    fn replies_through_scan(cfg: &HandshakeConfig) -> [Vec<u8>; 4] {
        [
            status_bytes(MessageRevision::SetMode, cfg.set_mode_id),
            version_rsp(cfg.version_id),
            status_bytes(MessageRevision::DeviceScan, cfg.device_scan_id),
            encode_device_add_ind(&fake_device()).to_vec(),
        ]
    }

    #[test]
    fn handshake_sends_set_mode_req_and_reads_status_rsp() {
        let cfg = fake_cfg();
        let mut transport = FakeTransport::new(replies_through_keep_alive(&cfg));

        handshake(&mut transport, &cfg).expect("set mode");

        let sent = parse_set_mode_req(&transport.sent()[0]).expect("req");
        assert_eq!(
            sent,
            SetModeReq {
                request_id: cfg.set_mode_id,
                service_mode: SERVICE_MODE_USB
            }
        );
    }

    #[test]
    fn handshake_sends_version_req_after_set_mode() {
        let cfg = fake_cfg();
        let mut transport = FakeTransport::new(replies_through_keep_alive(&cfg));

        handshake(&mut transport, &cfg).expect("version");

        let sent = parse_id_req(&transport.sent()[1], MessageRevision::Version).expect("req");
        assert_eq!(sent.request_id, cfg.version_id);
    }

    #[test]
    fn handshake_scans_then_reads_device_add_ind() {
        let cfg = fake_cfg();
        let mut transport = FakeTransport::new(replies_through_keep_alive(&cfg));

        handshake(&mut transport, &cfg).expect("scan");

        let sent = parse_id_req(&transport.sent()[2], MessageRevision::DeviceScan).expect("req");
        assert_eq!(sent.request_id, cfg.device_scan_id);
    }

    fn connect_rsp(cfg: &HandshakeConfig, status: u32) -> Vec<u8> {
        encode_connect_rsp(&ConnectRsp {
            request_id: cfg.connect_id,
            status,
            result: 0,
            cfg_id: cfg.cfg_id,
            ip: cfg.ip.clone(),
            port: cfg.port,
        })
        .to_vec()
    }

    fn replies_through_connect(cfg: &HandshakeConfig) -> Vec<Vec<u8>> {
        let mut replies = replies_through_scan(cfg).to_vec();
        replies.push(connect_rsp(cfg, 0));
        replies
    }

    #[test]
    fn handshake_sends_connect_req_after_device_add() {
        let cfg = fake_cfg();
        let mut transport = FakeTransport::new(replies_through_keep_alive(&cfg));

        handshake(&mut transport, &cfg).expect("connect");

        let sent = parse_connect_req(&transport.sent()[3]).expect("req");
        assert_eq!(sent.request_id, cfg.connect_id);
        assert_eq!(sent.cfg_id, cfg.cfg_id);
        assert_eq!(sent.ip, cfg.ip);
        assert_eq!(sent.port, cfg.port);
    }

    #[test]
    fn handshake_aborts_when_connect_rsp_status_is_nonzero() {
        let cfg = fake_cfg();
        let status: u32 = (1..1000).fake();
        let mut replies = replies_through_scan(&cfg).to_vec();
        replies.push(connect_rsp(&cfg, status));
        let mut transport = FakeTransport::new(replies);

        let err = handshake(&mut transport, &cfg).expect_err("abort");

        assert_eq!(err, HandshakeError::ConnectFailed { status });
        assert_eq!(transport.sent().len(), 4);
    }

    fn replies_through_keep_alive(cfg: &HandshakeConfig) -> Vec<Vec<u8>> {
        let mut replies = replies_through_connect(cfg);
        replies.push(status_bytes(MessageRevision::KeepAlive, cfg.keep_alive_id));
        replies
    }

    #[test]
    fn handshake_finishes_with_keep_alive() {
        let cfg = fake_cfg();
        let mut transport = FakeTransport::new(replies_through_keep_alive(&cfg));

        handshake(&mut transport, &cfg).expect("keep alive");

        assert_eq!(transport.sent().len(), 5);
        let sent = parse_id_req(&transport.sent()[4], MessageRevision::KeepAlive).expect("req");
        assert_eq!(sent.request_id, cfg.keep_alive_id);
    }

    #[test]
    fn handshake_transport_error_includes_detail() {
        let detail: String = (0..8)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect();
        let err = HandshakeError::Transport {
            detail: detail.clone(),
        };
        assert_eq!(
            err.to_string(),
            format!("ConnProt handshake transport: {detail}")
        );
    }
}
