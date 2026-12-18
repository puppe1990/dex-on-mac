//! ConnectionOpen (rev 20) codecs from `ConnProtBuildConnectionOpenReq` @ 0x49f64
//! and `ConnProtBuildConnectionOpenRsp` @ 0x4a1d4 in `ss_conn_service2`.
//!
//! `_CONN_CONNECTION_PARAM` (28 bytes): header `0x001c0101` (CCS, short 0x1c),
//! Operation, IpFamily, Protocol (6 TCP / 17 UDP), Port, DynamicPort and
//! ClientPort (from the app `USBConnection` inits).

use crate::codec::{parse_prefix, read_cstring, read_u32, write_cstring, write_prefix, CodecError};
use crate::handshake::{ConnTransport, HandshakeError};
use crate::message::{MessageKind, MessageRevision};

pub const CONNECTION_PARAM_LEN: usize = 0x1c;
pub const CONNECTION_OPEN_REQ_LEN: usize = 0x74;
pub const CONNECTION_OPEN_RSP_LEN: usize = 0x24;
pub const CONNECTION_PARAM_MAGIC: u32 = 0x001c_0101;
pub const OPERATION_CONNECT: u32 = 2;
pub const OPERATION_BIDIRECTIONAL: u32 = 3;
pub const IP_FAMILY_INET: u32 = 4;
pub const PROTOCOL_TCP: u32 = 6;
pub const PROTOCOL_UDP: u32 = 17;

const SUID_OFF: usize = 0x18;
const SUID_LEN: usize = 0x40;
const PARAM_OFF: usize = 0x58;
const CONNECTION_OPEN_REQUEST_ID: u32 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionParam {
    pub operation: u32,
    pub ip_family: u32,
    pub protocol: u32,
    pub port: u32,
    pub dynamic_port: u32,
    pub client_port: u32,
}

impl ConnectionParam {
    pub fn connect(protocol: u32, port: u32) -> Self {
        Self {
            operation: OPERATION_CONNECT,
            ip_family: IP_FAMILY_INET,
            protocol,
            port,
            dynamic_port: 0,
            client_port: 0,
        }
    }

    pub fn bidirectional(protocol: u32, port: u32, client_port: u32) -> Self {
        Self {
            operation: OPERATION_BIDIRECTIONAL,
            ip_family: IP_FAMILY_INET,
            protocol,
            port,
            dynamic_port: 0,
            client_port,
        }
    }
}

pub fn encode_connection_param(param: &ConnectionParam) -> [u8; CONNECTION_PARAM_LEN] {
    let mut bytes = [0u8; CONNECTION_PARAM_LEN];
    bytes[0..4].copy_from_slice(&CONNECTION_PARAM_MAGIC.to_le_bytes());
    let fields = [
        param.operation,
        param.ip_family,
        param.protocol,
        param.port,
        param.dynamic_port,
        param.client_port,
    ];
    for (index, value) in fields.iter().enumerate() {
        let at = 4 + index * 4;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

pub fn parse_connection_param(bytes: &[u8]) -> Result<ConnectionParam, CodecError> {
    if bytes.len() < CONNECTION_PARAM_LEN {
        return Err(CodecError::Truncated {
            got: bytes.len(),
            expected: CONNECTION_PARAM_LEN,
        });
    }
    let magic = read_u32(bytes, 0);
    if magic != CONNECTION_PARAM_MAGIC {
        return Err(CodecError::BadMagic { got: magic });
    }
    let field = |index: usize| read_u32(bytes, 4 + index * 4);
    Ok(ConnectionParam {
        operation: field(0),
        ip_family: field(1),
        protocol: field(2),
        port: field(3),
        dynamic_port: field(4),
        client_port: field(5),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionOpenReq {
    pub request_id: u32,
    pub cfg_id: u32,
    pub suid: String,
    pub param: ConnectionParam,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionOpenRsp {
    pub request_id: u32,
    pub status: u32,
    pub cfg_id: u32,
    pub response_port: u32,
    pub response_client_port: u32,
}

pub fn encode_connection_open_req(req: &ConnectionOpenReq) -> [u8; CONNECTION_OPEN_REQ_LEN] {
    let mut bytes = [0u8; CONNECTION_OPEN_REQ_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::ConnectionOpen,
        CONNECTION_OPEN_REQ_LEN as u32,
        MessageKind::Request,
        req.request_id,
    );
    bytes[20..24].copy_from_slice(&req.cfg_id.to_le_bytes());
    write_cstring(
        &mut bytes[SUID_OFF..SUID_OFF + SUID_LEN],
        &req.suid,
        SUID_LEN - 1,
    );
    bytes[PARAM_OFF..PARAM_OFF + CONNECTION_PARAM_LEN]
        .copy_from_slice(&encode_connection_param(&req.param));
    bytes
}

pub fn parse_connection_open_req(bytes: &[u8]) -> Result<ConnectionOpenReq, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        CONNECTION_OPEN_REQ_LEN,
        MessageRevision::ConnectionOpen,
        MessageKind::Request,
        CONNECTION_OPEN_REQ_LEN as u32,
    )?;
    Ok(ConnectionOpenReq {
        request_id,
        cfg_id: read_u32(rest, 0),
        suid: read_cstring(&bytes[SUID_OFF..SUID_OFF + SUID_LEN]),
        param: parse_connection_param(&bytes[PARAM_OFF..PARAM_OFF + CONNECTION_PARAM_LEN])?,
    })
}

pub fn encode_connection_open_rsp(rsp: &ConnectionOpenRsp) -> [u8; CONNECTION_OPEN_RSP_LEN] {
    let mut bytes = [0u8; CONNECTION_OPEN_RSP_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::ConnectionOpen,
        CONNECTION_OPEN_RSP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    bytes[24..28].copy_from_slice(&rsp.cfg_id.to_le_bytes());
    bytes[28..32].copy_from_slice(&rsp.response_port.to_le_bytes());
    bytes[32..36].copy_from_slice(&rsp.response_client_port.to_le_bytes());
    bytes
}

pub fn parse_connection_open_rsp(bytes: &[u8]) -> Result<ConnectionOpenRsp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        CONNECTION_OPEN_RSP_LEN,
        MessageRevision::ConnectionOpen,
        MessageKind::Response,
        CONNECTION_OPEN_RSP_LEN as u32,
    )?;
    Ok(ConnectionOpenRsp {
        request_id,
        status: read_u32(rest, 0),
        cfg_id: read_u32(rest, 4),
        response_port: read_u32(rest, 8),
        response_client_port: read_u32(rest, 12),
    })
}

pub fn format_connection_rsp(rsp: &ConnectionOpenRsp) -> String {
    format!(
        "connection rsp status={} cfg={} port={} client_port={}",
        rsp.status, rsp.cfg_id, rsp.response_port, rsp.response_client_port
    )
}

pub fn open_connection<T: ConnTransport>(
    transport: &mut T,
    cfg_id: u32,
    suid: &str,
    param: ConnectionParam,
) -> Result<ConnectionOpenRsp, HandshakeError> {
    let req = ConnectionOpenReq {
        request_id: CONNECTION_OPEN_REQUEST_ID,
        cfg_id,
        suid: suid.into(),
        param,
    };
    transport.send(&encode_connection_open_req(&req))?;
    let bytes = transport.recv()?;
    let rsp = parse_connection_open_rsp(&bytes).map_err(HandshakeError::Codec)?;
    if rsp.status != 0 {
        return Err(HandshakeError::ConnectionOpenFailed { status: rsp.status });
    }
    Ok(rsp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;
    use crate::usb_xfer::FakeBulk;
    use fake::{Fake, Faker};

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn fake_param() -> ConnectionParam {
        ConnectionParam {
            operation: (1..4).fake(),
            ip_family: (1..6).fake(),
            protocol: (6..18).fake(),
            port: (1..65535).fake(),
            dynamic_port: 0,
            client_port: (0..65535).fake(),
        }
    }

    fn fake_request() -> ConnectionOpenReq {
        ConnectionOpenReq {
            request_id: Faker.fake(),
            cfg_id: Faker.fake(),
            suid: "ce12b560-8fbe-45d3-8676-2baff0fd313a".into(),
            param: fake_param(),
        }
    }

    #[test]
    fn connection_param_roundtrips_28_bytes() {
        let param = fake_param();
        let bytes = encode_connection_param(&param);
        assert_eq!(bytes.len(), 0x1c);
        assert_eq!(le_u32(&bytes, 0), CONNECTION_PARAM_MAGIC);
        assert_eq!(le_u32(&bytes, 0), 0x001c0101);
        assert_eq!(le_u32(&bytes, 4), param.operation);
        assert_eq!(le_u32(&bytes, 24), param.client_port);
        assert_eq!(parse_connection_param(&bytes).expect("parse"), param);
    }

    #[test]
    fn parse_connection_param_rejects_bad_header() {
        let mut bytes = encode_connection_param(&fake_param());
        bytes[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let err = parse_connection_param(&bytes).expect_err("header");
        assert_eq!(err, CodecError::BadMagic { got: 0xdead_beef });
    }

    #[test]
    fn connect_and_bidirectional_param_constructors_set_operation_and_protocol() {
        let tcp = ConnectionParam::connect(PROTOCOL_TCP, 5000);
        assert_eq!(tcp.operation, OPERATION_CONNECT);
        assert_eq!(tcp.ip_family, IP_FAMILY_INET);
        assert_eq!(tcp.protocol, PROTOCOL_TCP);
        assert_eq!(tcp.port, 5000);
        assert_eq!(tcp.dynamic_port, 0);
        assert_eq!(tcp.client_port, 0);
        let udp = ConnectionParam::bidirectional(PROTOCOL_UDP, 7000, 7001);
        assert_eq!(udp.operation, OPERATION_BIDIRECTIONAL);
        assert_eq!(udp.protocol, PROTOCOL_UDP);
        assert_eq!(udp.port, 7000);
        assert_eq!(udp.client_port, 7001);
    }

    #[test]
    fn connection_open_req_is_116_bytes_with_cfg_suid_and_param() {
        let req = fake_request();
        let bytes = encode_connection_open_req(&req);
        assert_eq!(bytes.len(), 0x74);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 20);
        assert_eq!(le_u32(&bytes, 8), 0x74);
        assert_eq!(le_u32(&bytes, 12), 1);
        assert_eq!(le_u32(&bytes, 16), req.request_id);
        assert_eq!(le_u32(&bytes, 20), req.cfg_id);
        assert_eq!(le_u32(&bytes, 88), CONNECTION_PARAM_MAGIC);
        assert_eq!(parse_connection_open_req(&bytes).expect("parse"), req);
    }

    #[test]
    fn parse_connection_open_req_rejects_truncated() {
        let got = 0x20usize;
        let err = parse_connection_open_req(&[0u8; 0x20]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: 0x74
            }
        );
    }

    #[test]
    fn connection_open_rsp_is_36_bytes_with_status_cfg_and_ports() {
        let rsp = ConnectionOpenRsp {
            request_id: Faker.fake(),
            status: 0,
            cfg_id: Faker.fake(),
            response_port: (1..65535).fake(),
            response_client_port: (1..65535).fake(),
        };
        let bytes = encode_connection_open_rsp(&rsp);
        assert_eq!(bytes.len(), 0x24);
        assert_eq!(le_u32(&bytes, 4), 20);
        assert_eq!(le_u32(&bytes, 8), 0x24);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), rsp.request_id);
        assert_eq!(le_u32(&bytes, 20), rsp.status);
        assert_eq!(le_u32(&bytes, 24), rsp.cfg_id);
        assert_eq!(le_u32(&bytes, 28), rsp.response_port);
        assert_eq!(le_u32(&bytes, 32), rsp.response_client_port);
        assert_eq!(parse_connection_open_rsp(&bytes).expect("parse"), rsp);
    }

    #[test]
    fn format_connection_rsp_prints_status_cfg_and_ports() {
        let rsp = ConnectionOpenRsp {
            request_id: 7,
            status: 0,
            cfg_id: 1,
            response_port: 5001,
            response_client_port: 5002,
        };
        assert_eq!(
            format_connection_rsp(&rsp),
            "connection rsp status=0 cfg=1 port=5001 client_port=5002"
        );
    }

    #[test]
    fn open_connection_sends_req_and_returns_rsp() {
        let rsp = ConnectionOpenRsp {
            request_id: 7,
            status: 0,
            cfg_id: 1,
            response_port: 5001,
            response_client_port: 5002,
        };
        let mut bulk = FakeBulk::new([encode_connection_open_rsp(&rsp).to_vec()]);
        let param = ConnectionParam::connect(PROTOCOL_TCP, 5000);

        let got = open_connection(&mut bulk, 1, "suid", param.clone()).expect("open");

        assert_eq!(got, rsp);
        assert_eq!(bulk.sent().len(), 1);
        let sent = parse_connection_open_req(&bulk.sent()[0]).expect("req");
        assert_eq!(sent.request_id, 7);
        assert_eq!(sent.cfg_id, 1);
        assert_eq!(sent.suid, "suid");
        assert_eq!(sent.param, param);
    }

    #[test]
    fn open_connection_fails_on_nonzero_status() {
        let status: u32 = (1..1000).fake();
        let rsp = ConnectionOpenRsp {
            request_id: 7,
            status,
            cfg_id: 1,
            response_port: 0,
            response_client_port: 0,
        };
        let mut bulk = FakeBulk::new([encode_connection_open_rsp(&rsp).to_vec()]);

        let err = open_connection(
            &mut bulk,
            1,
            "suid",
            ConnectionParam::connect(PROTOCOL_TCP, 5000),
        )
        .expect_err("status");

        assert_eq!(err, HandshakeError::ConnectionOpenFailed { status });
        assert_eq!(
            err.to_string(),
            format!("ConnProt ConnectionOpenRsp status {status} abortou")
        );
    }
}
