//! ConnProt ExchangeConfig (rev 22) and `_CONN_CONFIGURATION` wire codecs.
//!
//! Evidence: `ConnProtBuildExchangeConfigReq` @ 0x2b8c4 and
//! `ConnProtBuildExchangeConfigRsp` @ 0x2bc24 in ss_conn_lib2.dylib. Config body
//! is 54 bytes: u16 UsbDeviceOSType + 13 u32 fields named by the
//! `Connsvc_USB_ExchangeConfiguration` logs.

use crate::codec::{parse_prefix, read_u32, write_prefix, CodecError};
use crate::message::{MessageKind, MessageRevision};

pub const CONN_CONFIGURATION_LEN: usize = 0x36;
pub const EXCHANGE_CONFIG_REQ_LEN: usize = 0x4a;
pub const EXCHANGE_CONFIG_RSP_LEN: usize = 0x4e;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnConfiguration {
    pub usb_device_os_type: u16,
    pub keep_alive_timeout_ms: u32,
    pub usb_buffer_size: u32,
    pub socket_buffer_size: u32,
    pub usb_write_queue_size: u32,
    pub usb_read_queue_size: u32,
    pub tcp_socket_send_buf_size: u32,
    pub tcp_socket_recv_buf_size: u32,
    pub udp_socket_send_buf_size: u32,
    pub udp_socket_recv_buf_size: u32,
    pub usb_tcp_sending_bytes_high: u32,
    pub usb_tcp_sending_bytes_low: u32,
    pub usb_udp_sending_bytes_high: u32,
    pub usb_udp_sending_bytes_low: u32,
}

impl ConnConfiguration {
    /// Config observada no ExchangeConfigRsp do S9+ (ostype=4, keepalive 3000).
    pub fn usb_default() -> Self {
        Self {
            usb_device_os_type: 4,
            keep_alive_timeout_ms: 3000,
            usb_buffer_size: 4095,
            socket_buffer_size: 4095,
            usb_write_queue_size: 262080,
            usb_read_queue_size: 65520,
            tcp_socket_send_buf_size: 1048576,
            tcp_socket_recv_buf_size: 1048576,
            udp_socket_send_buf_size: 1048576,
            udp_socket_recv_buf_size: 1048576,
            usb_tcp_sending_bytes_high: 524288,
            usb_tcp_sending_bytes_low: 262144,
            usb_udp_sending_bytes_high: 524288,
            usb_udp_sending_bytes_low: 262144,
        }
    }
}

pub fn encode_configuration(config: &ConnConfiguration) -> [u8; CONN_CONFIGURATION_LEN] {
    let mut bytes = [0u8; CONN_CONFIGURATION_LEN];
    bytes[0..2].copy_from_slice(&config.usb_device_os_type.to_le_bytes());
    let fields = [
        config.keep_alive_timeout_ms,
        config.usb_buffer_size,
        config.socket_buffer_size,
        config.usb_write_queue_size,
        config.usb_read_queue_size,
        config.tcp_socket_send_buf_size,
        config.tcp_socket_recv_buf_size,
        config.udp_socket_send_buf_size,
        config.udp_socket_recv_buf_size,
        config.usb_tcp_sending_bytes_high,
        config.usb_tcp_sending_bytes_low,
        config.usb_udp_sending_bytes_high,
        config.usb_udp_sending_bytes_low,
    ];
    for (index, value) in fields.iter().enumerate() {
        let at = 2 + index * 4;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

pub fn parse_configuration(bytes: &[u8]) -> Result<ConnConfiguration, CodecError> {
    if bytes.len() < CONN_CONFIGURATION_LEN {
        return Err(CodecError::Truncated {
            got: bytes.len(),
            expected: CONN_CONFIGURATION_LEN,
        });
    }
    let field = |index: usize| read_u32(bytes, 2 + index * 4);
    Ok(ConnConfiguration {
        usb_device_os_type: u16::from_le_bytes(bytes[0..2].try_into().unwrap()),
        keep_alive_timeout_ms: field(0),
        usb_buffer_size: field(1),
        socket_buffer_size: field(2),
        usb_write_queue_size: field(3),
        usb_read_queue_size: field(4),
        tcp_socket_send_buf_size: field(5),
        tcp_socket_recv_buf_size: field(6),
        udp_socket_send_buf_size: field(7),
        udp_socket_recv_buf_size: field(8),
        usb_tcp_sending_bytes_high: field(9),
        usb_tcp_sending_bytes_low: field(10),
        usb_udp_sending_bytes_high: field(11),
        usb_udp_sending_bytes_low: field(12),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeConfigReq {
    pub request_id: u32,
    pub config: ConnConfiguration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeConfigRsp {
    pub request_id: u32,
    pub status: u32,
    pub config: ConnConfiguration,
}

pub fn encode_exchange_config_req(req: &ExchangeConfigReq) -> [u8; EXCHANGE_CONFIG_REQ_LEN] {
    let mut bytes = [0u8; EXCHANGE_CONFIG_REQ_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::ExchangeConfig,
        EXCHANGE_CONFIG_REQ_LEN as u32,
        MessageKind::Request,
        req.request_id,
    );
    bytes[20..].copy_from_slice(&encode_configuration(&req.config));
    bytes
}

pub fn parse_exchange_config_req(bytes: &[u8]) -> Result<ExchangeConfigReq, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        EXCHANGE_CONFIG_REQ_LEN,
        MessageRevision::ExchangeConfig,
        MessageKind::Request,
        EXCHANGE_CONFIG_REQ_LEN as u32,
    )?;
    Ok(ExchangeConfigReq {
        request_id,
        config: parse_configuration(rest)?,
    })
}

pub fn encode_exchange_config_rsp(rsp: &ExchangeConfigRsp) -> [u8; EXCHANGE_CONFIG_RSP_LEN] {
    let mut bytes = [0u8; EXCHANGE_CONFIG_RSP_LEN];
    write_prefix(
        &mut bytes,
        MessageRevision::ExchangeConfig,
        EXCHANGE_CONFIG_RSP_LEN as u32,
        MessageKind::Response,
        rsp.request_id,
    );
    bytes[20..24].copy_from_slice(&rsp.status.to_le_bytes());
    bytes[24..].copy_from_slice(&encode_configuration(&rsp.config));
    bytes
}

pub fn parse_exchange_config_rsp(bytes: &[u8]) -> Result<ExchangeConfigRsp, CodecError> {
    let (request_id, rest) = parse_prefix(
        bytes,
        EXCHANGE_CONFIG_RSP_LEN,
        MessageRevision::ExchangeConfig,
        MessageKind::Response,
        EXCHANGE_CONFIG_RSP_LEN as u32,
    )?;
    Ok(ExchangeConfigRsp {
        request_id,
        status: read_u32(rest, 0),
        config: parse_configuration(&rest[4..])?,
    })
}

pub fn format_configuration(config: &ConnConfiguration) -> String {
    format!(
        "config ostype={} keepalive_ms={} usb_buffer={} socket_buffer={} write_queue={} read_queue={} tcp_send={} tcp_recv={} udp_send={} udp_recv={} tcp_high={} tcp_low={} udp_high={} udp_low={}",
        config.usb_device_os_type,
        config.keep_alive_timeout_ms,
        config.usb_buffer_size,
        config.socket_buffer_size,
        config.usb_write_queue_size,
        config.usb_read_queue_size,
        config.tcp_socket_send_buf_size,
        config.tcp_socket_recv_buf_size,
        config.udp_socket_send_buf_size,
        config.udp_socket_recv_buf_size,
        config.usb_tcp_sending_bytes_high,
        config.usb_tcp_sending_bytes_low,
        config.usb_udp_sending_bytes_high,
        config.usb_udp_sending_bytes_low,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::CONN_MAGIC;
    use crate::message::{MessageKind, MessageRevision};
    use fake::{Fake, Faker};

    fn le_u16(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn fake_config() -> ConnConfiguration {
        ConnConfiguration {
            usb_device_os_type: (0..16).fake::<u8>() as u16,
            keep_alive_timeout_ms: (1..60_000).fake(),
            usb_buffer_size: (1..8192).fake(),
            socket_buffer_size: (1..8192).fake(),
            usb_write_queue_size: (1..1_000_000).fake(),
            usb_read_queue_size: (1..1_000_000).fake(),
            tcp_socket_send_buf_size: (1..2_000_000).fake(),
            tcp_socket_recv_buf_size: (1..2_000_000).fake(),
            udp_socket_send_buf_size: (1..2_000_000).fake(),
            udp_socket_recv_buf_size: (1..2_000_000).fake(),
            usb_tcp_sending_bytes_high: (1..2_000_000).fake(),
            usb_tcp_sending_bytes_low: (1..2_000_000).fake(),
            usb_udp_sending_bytes_high: (1..2_000_000).fake(),
            usb_udp_sending_bytes_low: (1..2_000_000).fake(),
        }
    }

    #[test]
    fn conn_configuration_roundtrips_fifty_four_bytes() {
        let config = fake_config();
        let bytes = encode_configuration(&config);
        assert_eq!(bytes.len(), 0x36);
        assert_eq!(le_u16(&bytes, 0), config.usb_device_os_type);
        assert_eq!(le_u32(&bytes, 2), config.keep_alive_timeout_ms);
        assert_eq!(le_u32(&bytes, 6), config.usb_buffer_size);
        assert_eq!(le_u32(&bytes, 50), config.usb_udp_sending_bytes_low);
        assert_eq!(parse_configuration(&bytes).expect("parse"), config);
    }

    #[test]
    fn parse_configuration_rejects_truncated_body() {
        let got = 0x20usize;
        let err = parse_configuration(&[0u8; 0x20]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: 0x36
            }
        );
    }

    #[test]
    fn usb_default_matches_s9_plus_exchange_reply() {
        let config = ConnConfiguration::usb_default();
        assert_eq!(config.usb_device_os_type, 4);
        assert_eq!(config.keep_alive_timeout_ms, 3000);
        assert_eq!(config.usb_buffer_size, 4095);
        assert_eq!(config.socket_buffer_size, 4095);
        assert_eq!(config.usb_write_queue_size, 262080);
        assert_eq!(config.usb_read_queue_size, 65520);
        assert_eq!(config.tcp_socket_send_buf_size, 1048576);
        assert_eq!(config.tcp_socket_recv_buf_size, 1048576);
        assert_eq!(config.udp_socket_send_buf_size, 1048576);
        assert_eq!(config.udp_socket_recv_buf_size, 1048576);
        assert_eq!(config.usb_tcp_sending_bytes_high, 524288);
        assert_eq!(config.usb_tcp_sending_bytes_low, 262144);
        assert_eq!(config.usb_udp_sending_bytes_high, 524288);
        assert_eq!(config.usb_udp_sending_bytes_low, 262144);
    }

    #[test]
    fn exchange_config_req_is_74_bytes_with_config_at_14() {
        let req = ExchangeConfigReq {
            request_id: Faker.fake(),
            config: fake_config(),
        };
        let bytes = encode_exchange_config_req(&req);
        assert_eq!(bytes.len(), 0x4a);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 22);
        assert_eq!(le_u32(&bytes, 8), 0x4a);
        assert_eq!(le_u32(&bytes, 12), MessageKind::Request.to_u32());
        assert_eq!(le_u32(&bytes, 16), req.request_id);
        assert_eq!(le_u16(&bytes, 20), req.config.usb_device_os_type);
        assert_eq!(parse_exchange_config_req(&bytes).expect("parse"), req);
    }

    #[test]
    fn exchange_config_rsp_is_78_bytes_with_status_at_14_and_config_at_18() {
        let rsp = ExchangeConfigRsp {
            request_id: Faker.fake(),
            status: 0,
            config: fake_config(),
        };
        let bytes = encode_exchange_config_rsp(&rsp);
        assert_eq!(bytes.len(), 0x4e);
        assert_eq!(le_u32(&bytes, 0), CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 22);
        assert_eq!(le_u32(&bytes, 8), 0x4e);
        assert_eq!(le_u32(&bytes, 12), 2);
        assert_eq!(le_u32(&bytes, 16), rsp.request_id);
        assert_eq!(le_u32(&bytes, 20), 0);
        assert_eq!(le_u16(&bytes, 24), rsp.config.usb_device_os_type);
        assert_eq!(parse_exchange_config_rsp(&bytes).expect("parse"), rsp);
    }

    #[test]
    fn parse_exchange_config_rsp_rejects_truncated_buffer() {
        let got = 0x20usize;
        let err = parse_exchange_config_rsp(&[0u8; 0x20]).expect_err("truncated");
        assert_eq!(
            err,
            CodecError::Truncated {
                got,
                expected: 0x4e
            }
        );
    }

    #[test]
    fn parse_exchange_config_rsp_rejects_wrong_revision() {
        let mut bytes = encode_exchange_config_rsp(&ExchangeConfigRsp {
            request_id: Faker.fake(),
            status: 0,
            config: fake_config(),
        });
        bytes[4..8].copy_from_slice(&MessageRevision::Version.to_u32().to_le_bytes());
        let err = parse_exchange_config_rsp(&bytes).expect_err("revision");
        assert_eq!(
            err,
            CodecError::WrongRevision {
                got: MessageRevision::Version.to_u32(),
                expected: MessageRevision::ExchangeConfig.to_u32()
            }
        );
    }

    #[test]
    fn format_configuration_prints_all_fields() {
        let config = fake_config();
        assert_eq!(
            format_configuration(&config),
            format!(
                "config ostype={} keepalive_ms={} usb_buffer={} socket_buffer={} write_queue={} read_queue={} tcp_send={} tcp_recv={} udp_send={} udp_recv={} tcp_high={} tcp_low={} udp_high={} udp_low={}",
                config.usb_device_os_type,
                config.keep_alive_timeout_ms,
                config.usb_buffer_size,
                config.socket_buffer_size,
                config.usb_write_queue_size,
                config.usb_read_queue_size,
                config.tcp_socket_send_buf_size,
                config.tcp_socket_recv_buf_size,
                config.udp_socket_send_buf_size,
                config.udp_socket_recv_buf_size,
                config.usb_tcp_sending_bytes_high,
                config.usb_tcp_sending_bytes_low,
                config.usb_udp_sending_bytes_high,
                config.usb_udp_sending_bytes_low,
            )
        );
    }
}
