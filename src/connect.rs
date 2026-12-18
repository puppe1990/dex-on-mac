//! ConnectReq/Rsp from ConnProtBuildConnectReq at 0x29de8 and ConnectRsp at 0x29f7c.

use crate::codec::{parse_prefix, read_cstring, read_u32, write_cstring, write_prefix, CodecError};
use crate::message::{MessageKind, MessageRevision};

/// ConnectReq size from `mov w8, #0x2c`.
pub const CONNECT_REQ_LEN: usize = 0x2c;
/// ConnectRsp size from `mov w8, #0x34`.
pub const CONNECT_RSP_LEN: usize = 0x34;
const IP_SLOT_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectReq {
    pub request_id: u32,
    pub cfg_id: u32,
    pub ip: String,
    pub port: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRsp {
    pub request_id: u32,
    pub status: u32,
    pub result: i32,
    pub cfg_id: u32,
    pub ip: String,
    pub port: u32,
}

fn read_i32(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub fn encode_connect_req(req: &ConnectReq) -> [u8; CONNECT_REQ_LEN] {
    let mut bytes = [0u8; CONNECT_REQ_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::Connect,
        CONNECT_REQ_LEN as u32,
        MessageKind::Request,
        req.request_id,
    );
    bytes[20..24].copy_from_slice(&req.cfg_id.to_le_bytes());
    write_cstring(&mut bytes[24..24 + IP_SLOT_LEN], &req.ip, IP_SLOT_LEN - 1);
    bytes[40..44].copy_from_slice(&req.port.to_le_bytes());
    bytes
}

pub fn parse_connect_req(bytes: &[u8]) -> Result<ConnectReq, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        CONNECT_REQ_LEN,
        MessageRevision::Connect,
        MessageKind::Request,
        CONNECT_REQ_LEN as u32,
    )?;
    Ok(ConnectReq {
        request_id,
        cfg_id: read_u32(rest, 0),
        ip: read_cstring(&rest[4..4 + IP_SLOT_LEN]),
        port: read_u32(rest, 20),
    })
}

pub fn encode_connect_rsp(rsp: &ConnectRsp) -> [u8; CONNECT_RSP_LEN] {
    let mut bytes = [0u8; CONNECT_RSP_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::Connect,
        CONNECT_RSP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    bytes[24..28].copy_from_slice(&rsp.result.to_le_bytes());
    bytes[28..32].copy_from_slice(&rsp.cfg_id.to_le_bytes());
    write_cstring(&mut bytes[32..32 + IP_SLOT_LEN], &rsp.ip, IP_SLOT_LEN - 1);
    bytes[48..52].copy_from_slice(&rsp.port.to_le_bytes());
    bytes
}

pub fn parse_connect_rsp(bytes: &[u8]) -> Result<ConnectRsp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        CONNECT_RSP_LEN,
        MessageRevision::Connect,
        MessageKind::Response,
        CONNECT_RSP_LEN as u32,
    )?;
    Ok(ConnectRsp {
        request_id,
        status: read_u32(rest, 0),
        result: read_i32(rest, 4),
        cfg_id: read_u32(rest, 8),
        ip: read_cstring(&rest[12..12 + IP_SLOT_LEN]),
        port: read_u32(rest, 28),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;
    use fake::{Fake, Faker};

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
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

    #[test]
    fn connect_req_is_forty_four_bytes_with_cfg_ip_and_port() {
        let request_id: u32 = Faker.fake();
        let cfg_id: u32 = Faker.fake();
        let ip = fake_ipv4();
        let port: u32 = (1..65535).fake();
        let bytes = encode_connect_req(&ConnectReq {
            request_id,
            cfg_id,
            ip: ip.clone(),
            port,
        });
        assert_eq!(bytes.len(), 0x2c);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 3);
        assert_eq!(le_u32(&bytes, 8), 0x2c);
        assert_eq!(le_u32(&bytes, 12), 1);
        assert_eq!(le_u32(&bytes, 16), request_id);
        assert_eq!(le_u32(&bytes, 20), cfg_id);
        let cstr = bytes[24..40].split(|b| *b == 0).next().unwrap();
        assert_eq!(cstr, ip.as_bytes());
        assert_eq!(le_u32(&bytes, 40), port);
        assert_eq!(
            parse_connect_req(&bytes).expect("parse"),
            ConnectReq {
                request_id,
                cfg_id,
                ip,
                port
            }
        );
    }

    #[test]
    fn connect_rsp_is_fifty_two_bytes_with_status_cfg_ip_and_port() {
        let request_id: u32 = Faker.fake();
        let status: u32 = Faker.fake();
        let result: i32 = Faker.fake();
        let cfg_id: u32 = Faker.fake();
        let ip = fake_ipv4();
        let port: u32 = (1..65535).fake();
        let bytes = encode_connect_rsp(&ConnectRsp {
            request_id,
            status,
            result,
            cfg_id,
            ip: ip.clone(),
            port,
        });
        assert_eq!(bytes.len(), 0x34);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 3);
        assert_eq!(le_u32(&bytes, 8), 0x34);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), request_id);
        assert_eq!(le_u32(&bytes, 20), status);
        assert_eq!(
            i32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            result
        );
        assert_eq!(le_u32(&bytes, 28), cfg_id);
        let cstr = bytes[32..48].split(|b| *b == 0).next().unwrap();
        assert_eq!(cstr, ip.as_bytes());
        assert_eq!(le_u32(&bytes, 48), port);
        assert_eq!(
            parse_connect_rsp(&bytes).expect("parse"),
            ConnectRsp {
                request_id,
                status,
                result,
                cfg_id,
                ip,
                port
            }
        );
    }

    #[test]
    fn parse_connect_req_rejects_truncated_buffer() {
        let got = 12usize;
        let err = parse_connect_req(&[0u8; 12]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: CONNECT_REQ_LEN
            }
        );
    }
}
