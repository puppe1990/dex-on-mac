//! ExchangeConfig + ActivateConfig after USB attach (`Connsvc_USB_DecideHostConfiguration`).

use crate::codec::{encode_id_req, parse_status_rsp, IdReq};
use crate::config::{
    encode_exchange_config_req, format_configuration, parse_exchange_config_rsp, ConnConfiguration,
    ExchangeConfigReq, ExchangeConfigRsp,
};
use crate::handshake::{ConnTransport, HandshakeError};
use crate::message::MessageRevision;

const EXCHANGE_REQUEST_ID: u32 = 4;
const ACTIVATE_REQUEST_ID: u32 = 5;
const KEEPALIVE_REQUEST_ID: u32 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureInfo {
    pub exchange_status: u32,
    pub configuration: ConnConfiguration,
    pub activate_status: u32,
}

pub fn configure<T: ConnTransport>(
    transport: &mut T,
    proposed: &ConnConfiguration,
) -> Result<ConfigureInfo, HandshakeError> {
    let exchange = exchange_step(transport, proposed)?;
    if exchange.status != 0 {
        return Err(HandshakeError::ExchangeFailed {
            status: exchange.status,
        });
    }
    let activate_status = activate_step(transport)?;
    if activate_status != 0 {
        return Err(HandshakeError::ActivateFailed {
            status: activate_status,
        });
    }
    Ok(ConfigureInfo {
        exchange_status: exchange.status,
        configuration: exchange.config,
        activate_status,
    })
}

fn exchange_step<T: ConnTransport>(
    transport: &mut T,
    proposed: &ConnConfiguration,
) -> Result<ExchangeConfigRsp, HandshakeError> {
    let req = ExchangeConfigReq {
        request_id: EXCHANGE_REQUEST_ID,
        config: proposed.clone(),
    };
    transport.send(&encode_exchange_config_req(&req))?;
    let bytes = transport.recv()?;
    parse_exchange_config_rsp(&bytes).map_err(HandshakeError::Codec)
}

fn activate_step<T: ConnTransport>(transport: &mut T) -> Result<u32, HandshakeError> {
    let req = IdReq {
        revision: MessageRevision::ActivateConfig,
        request_id: ACTIVATE_REQUEST_ID,
    };
    transport.send(&encode_id_req(req))?;
    let bytes = transport.recv()?;
    let rsp =
        parse_status_rsp(&bytes, MessageRevision::ActivateConfig).map_err(HandshakeError::Codec)?;
    Ok(rsp.status)
}

pub fn keep_alive<T: ConnTransport>(transport: &mut T) -> Result<u32, HandshakeError> {
    let req = IdReq {
        revision: MessageRevision::KeepAlive,
        request_id: KEEPALIVE_REQUEST_ID,
    };
    transport.send(&encode_id_req(req))?;
    let bytes = transport.recv()?;
    let rsp =
        parse_status_rsp(&bytes, MessageRevision::KeepAlive).map_err(HandshakeError::Codec)?;
    if rsp.status != 0 {
        return Err(HandshakeError::KeepAliveFailed { status: rsp.status });
    }
    Ok(rsp.status)
}

pub fn format_configure_report(info: &ConfigureInfo) -> String {
    format!(
        "exchange status={}\n{}\nactivate status={}",
        info.exchange_status,
        format_configuration(&info.configuration),
        info.activate_status
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_status_rsp, StatusRsp};
    use crate::config::{encode_exchange_config_rsp, parse_exchange_config_req, ExchangeConfigRsp};
    use crate::handshake::HandshakeError;
    use crate::header::ConnStackHeader;
    use crate::message::MessageRevision;
    use crate::usb_xfer::FakeBulk;
    use fake::Fake;

    fn fake_config() -> ConnConfiguration {
        ConnConfiguration::usb_default()
    }

    #[test]
    fn configure_exchanges_config_and_activates() {
        let config = fake_config();
        let replies = vec![
            encode_exchange_config_rsp(&ExchangeConfigRsp {
                request_id: 4,
                status: 0,
                config: config.clone(),
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::ActivateConfig,
                request_id: 5,
                status: 0,
            })
            .to_vec(),
        ];
        let mut bulk = FakeBulk::new(replies);

        let info = configure(&mut bulk, &config).expect("configure");

        assert_eq!(info.exchange_status, 0);
        assert_eq!(info.configuration, config);
        assert_eq!(info.activate_status, 0);
        assert_eq!(bulk.sent().len(), 2);
        let req = parse_exchange_config_req(&bulk.sent()[0]).expect("exchange req");
        assert_eq!(req.request_id, 4);
        assert_eq!(req.config, config);
        let activate = ConnStackHeader::parse(&bulk.sent()[1]).expect("activate header");
        assert_eq!(activate.revision, MessageRevision::ActivateConfig);
    }

    #[test]
    fn configure_fails_on_nonzero_exchange_status() {
        let status: u32 = (1..1000).fake();
        let replies = vec![encode_exchange_config_rsp(&ExchangeConfigRsp {
            request_id: 4,
            status,
            config: fake_config(),
        })
        .to_vec()];
        let mut bulk = FakeBulk::new(replies);

        let err = configure(&mut bulk, &fake_config()).expect_err("exchange status");

        assert_eq!(err, HandshakeError::ExchangeFailed { status });
        assert_eq!(
            err.to_string(),
            format!("ConnProt ExchangeConfigRsp status {status} abortou")
        );
        assert_eq!(bulk.sent().len(), 1);
    }

    #[test]
    fn configure_fails_on_nonzero_activate_status() {
        let status: u32 = (1..1000).fake();
        let replies = vec![
            encode_exchange_config_rsp(&ExchangeConfigRsp {
                request_id: 4,
                status: 0,
                config: fake_config(),
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::ActivateConfig,
                request_id: 5,
                status,
            })
            .to_vec(),
        ];
        let mut bulk = FakeBulk::new(replies);

        let err = configure(&mut bulk, &fake_config()).expect_err("activate status");

        assert_eq!(err, HandshakeError::ActivateFailed { status });
        assert_eq!(
            err.to_string(),
            format!("ConnProt ActivateConfigRsp status {status} abortou")
        );
    }

    #[test]
    fn format_configure_report_prints_exchange_config_and_activate() {
        let info = ConfigureInfo {
            exchange_status: 0,
            configuration: fake_config(),
            activate_status: 0,
        };
        assert_eq!(
            format_configure_report(&info),
            format!(
                "exchange status=0\n{}\nactivate status=0",
                format_configuration(&info.configuration)
            )
        );
    }

    #[test]
    fn keep_alive_sends_rev_ten_and_reads_status() {
        let replies = vec![encode_status_rsp(StatusRsp {
            revision: MessageRevision::KeepAlive,
            request_id: 6,
            status: 0,
        })
        .to_vec()];
        let mut bulk = FakeBulk::new(replies);

        let status = keep_alive(&mut bulk).expect("keep alive");

        assert_eq!(status, 0);
        assert_eq!(bulk.sent().len(), 1);
        let req = crate::codec::parse_id_req(&bulk.sent()[0], MessageRevision::KeepAlive)
            .expect("keep alive req");
        assert_eq!(req.request_id, 6);
    }

    #[test]
    fn keep_alive_fails_on_nonzero_status() {
        let status: u32 = (1..1000).fake();
        let replies = vec![encode_status_rsp(StatusRsp {
            revision: MessageRevision::KeepAlive,
            request_id: 6,
            status,
        })
        .to_vec()];
        let mut bulk = FakeBulk::new(replies);

        let err = keep_alive(&mut bulk).expect_err("keepalive status");

        assert_eq!(err, HandshakeError::KeepAliveFailed { status });
        assert_eq!(
            err.to_string(),
            format!("ConnProt KeepAliveRsp status {status} abortou")
        );
    }
}
