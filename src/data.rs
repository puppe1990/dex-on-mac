//! DataReq/DataResp (rev 5) codecs from `ConnProtBuildDataReq` @ 0x2b0bc and
//! `ConnProtBuildDataResp` @ 0x2b140 in `ss_conn_lib2.dylib`.
//!
//! `_CONN_STACK_DATA_REQ` is a 0x38-byte header plus payload: request_id @0x10
//! (auto-incremented by the original builder), protocol @0x14, CfgId @0x18
//! (u16 lookup in `Connsvc_Data_Tcp_ConfigFind`), IpFamily @0x1c, sport @0x20
//! (sender connection id, u16), dport @0x24 (receiver connection id, u16;
//! `Connsvc_Data_Tcp_ConnectionFind` @ 0x10004e8d0 compares it with
//! connection+0x4), rqport @0x28 (config.port), rsport @0x2c (config listen
//! port, 0 on a connector), data offset @0x30 (= 0x38), data length @0x34,
//! payload @0x38.
//!
//! `_CONN_STACK_DATA_RESP` is fixed 0x20 bytes: request_id @0x10, status @0x14,
//! message_length (Byte_transferred) @0x18, network_error @0x1c.

use crate::codec::{parse_prefix, read_u32, CodecError};
use crate::handshake::{ConnTransport, HandshakeError};
use crate::header::HEADER_LEN;
use crate::message::{MessageKind, MessageRevision};

pub const DATA_REQ_HEADER_LEN: usize = 0x38;
pub const DATA_RESP_LEN: usize = 0x20;
pub const DATA_OFFSET: u32 = 0x38;

// Offsets are relative to the fields block after request_id (@0x14 absolute).
const PROTOCOL_OFF: usize = 0x00;
const CFG_ID_OFF: usize = 0x04;
const IP_FAMILY_OFF: usize = 0x08;
const SPORT_OFF: usize = 0x0c;
const DPORT_OFF: usize = 0x10;
const RQPORT_OFF: usize = 0x14;
const RSPORT_OFF: usize = 0x18;
const DATA_OFFSET_FIELD_OFF: usize = 0x1c;
const DATA_LENGTH_FIELD_OFF: usize = 0x20;
const DATA_FIELDS_START: usize = HEADER_LEN + 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataReq {
    pub request_id: u32,
    pub protocol: u32,
    pub cfg_id: u32,
    pub ip_family: u32,
    pub sport: u32,
    pub dport: u32,
    pub rqport: u32,
    pub rsport: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataResp {
    pub request_id: u32,
    pub status: u32,
    pub message_length: u32,
    pub network_error: u32,
}

pub fn encode_data_req(req: &DataReq) -> Vec<u8> {
    let size = DATA_REQ_HEADER_LEN + req.payload.len();
    let mut bytes = vec![0u8; size];
    crate::codec::write_prefix(
        &mut bytes,
        MessageRevision::Data,
        size as u32,
        MessageKind::Request,
        req.request_id,
    );
    let fields = [
        (PROTOCOL_OFF, req.protocol),
        (CFG_ID_OFF, req.cfg_id),
        (IP_FAMILY_OFF, req.ip_family),
        (SPORT_OFF, req.sport),
        (DPORT_OFF, req.dport),
        (RQPORT_OFF, req.rqport),
        (RSPORT_OFF, req.rsport),
        (DATA_OFFSET_FIELD_OFF, DATA_OFFSET),
        (DATA_LENGTH_FIELD_OFF, req.payload.len() as u32),
    ];
    write_data_fields(&mut bytes, fields);
    bytes[DATA_REQ_HEADER_LEN..].copy_from_slice(&req.payload);
    bytes
}

fn write_data_fields(bytes: &mut [u8], fields: [(usize, u32); 9]) {
    for (offset, value) in fields {
        let at = DATA_FIELDS_START + offset;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
}

pub fn parse_data_req(bytes: &[u8]) -> Result<DataReq, CodecError> {
    if bytes.len() < DATA_REQ_HEADER_LEN {
        return Err(CodecError::Truncated {
            got: bytes.len(),
            expected: DATA_REQ_HEADER_LEN,
        });
    }
    let (request_id, rest) = parse_prefix(
        bytes,
        DATA_REQ_HEADER_LEN,
        MessageRevision::Data,
        MessageKind::Request,
        bytes.len() as u32,
    )?;
    check_data_layout(rest, bytes.len() - DATA_REQ_HEADER_LEN)?;
    Ok(data_req_from_fields(
        request_id,
        rest,
        &bytes[DATA_REQ_HEADER_LEN..],
    ))
}

fn check_data_layout(rest: &[u8], payload_len: usize) -> Result<(), CodecError> {
    let data_offset = read_u32(rest, DATA_OFFSET_FIELD_OFF);
    if data_offset != DATA_OFFSET {
        return Err(CodecError::WrongDataOffset {
            got: data_offset,
            expected: DATA_OFFSET,
        });
    }
    let data_length = read_u32(rest, DATA_LENGTH_FIELD_OFF);
    if data_length as usize != payload_len {
        return Err(CodecError::WrongDataLength {
            got: data_length,
            expected: payload_len as u32,
        });
    }
    Ok(())
}

fn data_req_from_fields(request_id: u32, rest: &[u8], payload: &[u8]) -> DataReq {
    DataReq {
        request_id,
        protocol: read_u32(rest, PROTOCOL_OFF),
        cfg_id: read_u32(rest, CFG_ID_OFF),
        ip_family: read_u32(rest, IP_FAMILY_OFF),
        sport: read_u32(rest, SPORT_OFF),
        dport: read_u32(rest, DPORT_OFF),
        rqport: read_u32(rest, RQPORT_OFF),
        rsport: read_u32(rest, RSPORT_OFF),
        payload: payload.to_vec(),
    }
}

pub fn encode_data_resp(rsp: &DataResp) -> [u8; DATA_RESP_LEN] {
    let mut bytes = [0u8; DATA_RESP_LEN];
    crate::codec::write_prefix(
        &mut bytes,
        MessageRevision::Data,
        DATA_RESP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    bytes[24..28].copy_from_slice(&rsp.message_length.to_le_bytes());
    bytes[28..32].copy_from_slice(&rsp.network_error.to_le_bytes());
    bytes
}

pub fn parse_data_resp(bytes: &[u8]) -> Result<DataResp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        DATA_RESP_LEN,
        MessageRevision::Data,
        MessageKind::Response,
        DATA_RESP_LEN as u32,
    )?;
    Ok(DataResp {
        request_id,
        status: read_u32(rest, 0),
        message_length: read_u32(rest, 4),
        network_error: read_u32(rest, 8),
    })
}

pub fn format_data_req(req: &DataReq) -> String {
    format!(
        "data req protocol={} cfg={} ip_family={} sport={} dport={} rqport={} rsport={} payload={}",
        req.protocol,
        req.cfg_id,
        req.ip_family,
        req.sport,
        req.dport,
        req.rqport,
        req.rsport,
        req.payload.len()
    )
}

pub fn format_data_resp(rsp: &DataResp) -> String {
    format!(
        "data rsp status={} message_length={} network_error={}",
        rsp.status, rsp.message_length, rsp.network_error
    )
}

pub fn send_data<T: ConnTransport>(
    transport: &mut T,
    req: &DataReq,
) -> Result<DataResp, HandshakeError> {
    transport.send(&encode_data_req(req))?;
    let bytes = transport.recv()?;
    let rsp = parse_data_resp(&bytes).map_err(HandshakeError::Codec)?;
    if rsp.status != 0 {
        return Err(HandshakeError::DataFailed { status: rsp.status });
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

    fn fake_payload(max_len: usize) -> Vec<u8> {
        let len: usize = (0..=max_len).fake();
        (0..len).map(|_| Faker.fake::<u8>()).collect()
    }

    fn fake_req() -> DataReq {
        DataReq {
            request_id: Faker.fake(),
            protocol: if Faker.fake::<bool>() { 6 } else { 17 },
            cfg_id: (1..1000).fake(),
            ip_family: 4,
            sport: (1..=u16::MAX as u32).fake(),
            dport: (1..=u16::MAX as u32).fake(),
            rqport: (1..=u16::MAX as u32).fake(),
            rsport: (1..=u16::MAX as u32).fake(),
            payload: fake_payload(64),
        }
    }

    fn fake_resp() -> DataResp {
        DataResp {
            request_id: Faker.fake(),
            status: 0,
            message_length: Faker.fake(),
            network_error: 0,
        }
    }

    #[test]
    fn data_req_is_0x38_plus_payload_with_rev_5_and_kind_1() {
        let req = fake_req();
        let bytes = encode_data_req(&req);
        let size = 0x38 + req.payload.len();
        assert_eq!(bytes.len(), size);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 5);
        assert_eq!(le_u32(&bytes, 8), size as u32);
        assert_eq!(le_u32(&bytes, 12), 1);
        assert_eq!(le_u32(&bytes, 16), req.request_id);
        assert_eq!(le_u32(&bytes, 0x14), req.protocol);
        assert_eq!(le_u32(&bytes, 0x18), req.cfg_id);
        assert_eq!(le_u32(&bytes, 0x1c), req.ip_family);
        assert_eq!(le_u32(&bytes, 0x20), req.sport);
        assert_eq!(le_u32(&bytes, 0x24), req.dport);
        assert_eq!(le_u32(&bytes, 0x28), req.rqport);
        assert_eq!(le_u32(&bytes, 0x2c), req.rsport);
        assert_eq!(le_u32(&bytes, 0x30), DATA_OFFSET);
        assert_eq!(le_u32(&bytes, 0x34), req.payload.len() as u32);
        assert_eq!(&bytes[0x38..], req.payload.as_slice());
        assert_eq!(parse_data_req(&bytes).expect("parse"), req);
    }

    #[test]
    fn parse_data_req_rejects_truncated_buffer() {
        let got = 0x20usize;
        let err = parse_data_req(&[0u8; 0x20]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: DATA_REQ_HEADER_LEN
            }
        );
    }

    #[test]
    fn parse_data_req_rejects_wrong_data_offset() {
        let req = fake_req();
        let mut bytes = encode_data_req(&req);
        bytes[0x30..0x34].copy_from_slice(&0x40u32.to_le_bytes());
        let err = parse_data_req(&bytes).expect_err("offset");
        assert_eq!(
            err,
            CodecError::WrongDataOffset {
                got: 0x40,
                expected: DATA_OFFSET
            }
        );
    }

    #[test]
    fn parse_data_req_rejects_wrong_data_length() {
        let req = fake_req();
        let mut bytes = encode_data_req(&req);
        let expected = req.payload.len() as u32;
        let got = expected + 7;
        bytes[0x34..0x38].copy_from_slice(&got.to_le_bytes());
        let err = parse_data_req(&bytes).expect_err("length");
        assert_eq!(err, CodecError::WrongDataLength { got, expected });
    }

    #[test]
    fn data_resp_is_0x20_with_rev_5_and_kind_2() {
        let mut rsp = fake_resp();
        rsp.network_error = (1..500).fake();
        let bytes = encode_data_resp(&rsp);
        assert_eq!(bytes.len(), 0x20);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 5);
        assert_eq!(le_u32(&bytes, 8), 0x20);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), rsp.request_id);
        assert_eq!(le_u32(&bytes, 20), rsp.status);
        assert_eq!(le_u32(&bytes, 24), rsp.message_length);
        assert_eq!(le_u32(&bytes, 28), rsp.network_error);
        assert_eq!(parse_data_resp(&bytes).expect("parse"), rsp);
    }

    #[test]
    fn format_data_req_and_resp_print_the_fields() {
        let req = DataReq {
            request_id: 8,
            protocol: 6,
            cfg_id: 1,
            ip_family: 4,
            sport: 5000,
            dport: 5000,
            rqport: 5000,
            rsport: 0,
            payload: b"hi".to_vec(),
        };
        assert_eq!(
            format_data_req(&req),
            "data req protocol=6 cfg=1 ip_family=4 sport=5000 dport=5000 rqport=5000 rsport=0 payload=2"
        );
        let rsp = DataResp {
            request_id: 8,
            status: 0,
            message_length: 2,
            network_error: 0,
        };
        assert_eq!(
            format_data_resp(&rsp),
            "data rsp status=0 message_length=2 network_error=0"
        );
    }

    #[test]
    fn send_data_sends_req_and_returns_resp() {
        let req = fake_req();
        let rsp = DataResp {
            request_id: req.request_id,
            status: 0,
            message_length: req.payload.len() as u32,
            network_error: 0,
        };
        let mut bulk = FakeBulk::new([encode_data_resp(&rsp).to_vec()]);

        let got = send_data(&mut bulk, &req).expect("data");

        assert_eq!(got, rsp);
        assert_eq!(bulk.sent().len(), 1);
        assert_eq!(parse_data_req(&bulk.sent()[0]).expect("req"), req);
    }

    #[test]
    fn send_data_fails_on_nonzero_status() {
        let req = fake_req();
        let status: u32 = (1..1000).fake();
        let rsp = DataResp {
            request_id: req.request_id,
            status,
            message_length: req.payload.len() as u32,
            network_error: 0,
        };
        let mut bulk = FakeBulk::new([encode_data_resp(&rsp).to_vec()]);

        let err = send_data(&mut bulk, &req).expect_err("status");

        assert_eq!(err, HandshakeError::DataFailed { status });
        assert_eq!(
            err.to_string(),
            format!("ConnProt DataResp status {status} abortou")
        );
    }
}
