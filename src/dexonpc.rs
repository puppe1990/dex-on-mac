//! DEXONPC overlay reconstructed from thin arm64 `Samsung DeX`.
//!
//! Two Evidence-backed wires share this module:
//! - WLAN TCP (`WLanDiscoverManager`): ASCII fields joined by `/&%`, event at
//!   index 1 (`DEXONPC_CONN_REQ` / `RESP_OK` / `RESP_FAIL`).
//! - Loopback 50912 (`AppStartSender::sendDopStart`): ConnProt VersionReq then
//!   APP_ATTACHED_IND (MessageId 12, size 0x110).

/// Loopback port from `AppStartSender::startSending` (`0xc6e0`).
pub const DEXONPC_PORT: u16 = 50912;
/// Event name at WLAN field index 1. CFString base `0x1002ee3f8`.
pub const DEXONPC_CONN_REQ: &str = "DEXONPC_CONN_REQ";
pub const DEXONPC_CONN_RESP_OK: &str = "DEXONPC_CONN_RESP_OK";
pub const DEXONPC_CONN_RESP_FAIL: &str = "DEXONPC_CONN_RESP_FAIL";
/// `componentsJoinedByString:` CFString at `0x1002e7438`, cstring `/&%`.
pub const WLAN_FIELD_SEP: &str = "/&%";
/// UDP/TCP channel field 0 (`cf_COM_SEC_ANDROID_APP_DEXONPC`).
pub const DEXONPC_CHANNEL: &str = "COM.SEC.ANDROID.APP.DEXONPC";

pub fn encode_wlan_event(channel: &str, event: &str, extras: &[&str]) -> String {
    let mut fields = Vec::with_capacity(2 + extras.len());
    fields.push(channel);
    fields.push(event);
    fields.extend(extras.iter().copied());
    fields.join(WLAN_FIELD_SEP)
}

pub fn encode_conn_req(channel: &str, extras: &[&str]) -> String {
    encode_wlan_event(channel, DEXONPC_CONN_REQ, extras)
}

pub fn exchange_conn_req<T: crate::handshake::ConnTransport>(
    transport: &mut T,
    channel: &str,
    extras: &[&str],
) -> Result<(), DexonpcError> {
    let req = encode_conn_req(channel, extras);
    transport.send(req.as_bytes()).map_err(map_transport)?;
    let reply = transport.recv().map_err(map_transport)?;
    let text = String::from_utf8(reply).map_err(|err| DexonpcError::InvalidUtf8 {
        received: String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })?;
    parse_conn_resp(&text)
}

fn map_transport(err: crate::handshake::HandshakeError) -> DexonpcError {
    match err {
        crate::handshake::HandshakeError::NoReply => DexonpcError::NoReply,
        other => DexonpcError::Transport {
            detail: other.to_string(),
        },
    }
}

pub fn wlan_event_name(msg: &str) -> Result<&str, DexonpcError> {
    msg.split(WLAN_FIELD_SEP)
        .nth(1)
        .filter(|event| !event.is_empty())
        .ok_or_else(|| DexonpcError::MissingEvent {
            received: msg.to_string(),
        })
}

pub fn parse_conn_resp(msg: &str) -> Result<(), DexonpcError> {
    let event = wlan_event_name(msg)?;
    if event == DEXONPC_CONN_RESP_OK {
        return Ok(());
    }
    if event == DEXONPC_CONN_RESP_FAIL {
        return Err(DexonpcError::RespFail {
            received: msg.to_string(),
        });
    }
    Err(DexonpcError::UnexpectedEvent {
        got: event.to_string(),
        received: msg.to_string(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DexonpcError {
    MissingEvent { received: String },
    UnexpectedEvent { got: String, received: String },
    RespFail { received: String },
    NoReply,
    InvalidUtf8 { received: String },
    Transport { detail: String },
}

impl std::fmt::Display for DexonpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingEvent { received } => {
                write!(f, "DEXONPC WLAN message missing event field: {received}")
            }
            Self::UnexpectedEvent { got, received } => {
                write!(f, "DEXONPC WLAN event {got} in {received}")
            }
            Self::RespFail { received } => {
                write!(f, "DEXONPC_CONN_RESP_FAIL received: {received}")
            }
            Self::NoReply => write!(f, "DEXONPC overlay got no reply from transport"),
            Self::InvalidUtf8 { received } => {
                write!(f, "DEXONPC overlay reply is not UTF-8: {received}")
            }
            Self::Transport { detail } => write!(f, "DEXONPC overlay transport: {detail}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::FakeTransport;
    use fake::Fake;

    #[test]
    fn overlay_port_is_50912_from_app_start_sender() {
        assert_eq!(DEXONPC_PORT, 50912);
    }

    #[test]
    fn wlan_tokens_match_cfstring_cstring_pool() {
        assert_eq!(DEXONPC_CONN_REQ, "DEXONPC_CONN_REQ");
        assert_eq!(DEXONPC_CONN_RESP_OK, "DEXONPC_CONN_RESP_OK");
        assert_eq!(DEXONPC_CONN_RESP_FAIL, "DEXONPC_CONN_RESP_FAIL");
    }

    #[test]
    fn wlan_join_and_channel_match_discover_manager() {
        assert_eq!(WLAN_FIELD_SEP, "/&%");
        assert_eq!(DEXONPC_CHANNEL, "COM.SEC.ANDROID.APP.DEXONPC");
    }

    fn fake_ascii(len: usize) -> String {
        (0..len)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect()
    }

    #[test]
    fn encode_conn_req_puts_event_at_wlan_field_index_one() {
        let mac = fake_ascii(12);
        let name = fake_ascii(8);
        let ip = fake_ascii(7);
        let msg = encode_conn_req(DEXONPC_CHANNEL, &[&mac, &name, &ip]);
        let fields: Vec<&str> = msg.split(WLAN_FIELD_SEP).collect();
        assert_eq!(fields[0], DEXONPC_CHANNEL);
        assert_eq!(fields[1], DEXONPC_CONN_REQ);
        assert_eq!(fields[2], mac);
        assert_eq!(fields[3], name);
        assert_eq!(fields[4], ip);
    }

    #[test]
    fn parse_conn_resp_accepts_resp_ok_at_field_one() {
        let extra = fake_ascii(6);
        let msg = encode_wlan_event(DEXONPC_CHANNEL, DEXONPC_CONN_RESP_OK, &[&extra]);
        parse_conn_resp(&msg).expect("RESP_OK");
    }

    #[test]
    fn parse_conn_resp_fail_returns_error_with_received_string() {
        let extra = fake_ascii(6);
        let msg = encode_wlan_event(DEXONPC_CHANNEL, DEXONPC_CONN_RESP_FAIL, &[&extra]);
        let err = parse_conn_resp(&msg).expect_err("RESP_FAIL");
        assert_eq!(
            err,
            DexonpcError::RespFail {
                received: msg.clone()
            }
        );
        assert!(
            err.to_string().contains(&msg),
            "error must echo the received string, got {err}"
        );
    }

    #[test]
    fn fake_transport_roundtrip_req_to_resp_ok() {
        let extra = fake_ascii(5);
        let reply = encode_wlan_event(DEXONPC_CHANNEL, DEXONPC_CONN_RESP_OK, &[&extra]);
        let mut transport = FakeTransport::new([reply.into_bytes()]);
        exchange_conn_req(&mut transport, DEXONPC_CHANNEL, &[&extra]).expect("roundtrip");
        let sent = String::from_utf8(transport.sent()[0].clone()).expect("utf8");
        assert_eq!(wlan_event_name(&sent).expect("event"), DEXONPC_CONN_REQ);
    }

    #[test]
    fn fake_transport_resp_fail_keeps_received_string() {
        let extra = fake_ascii(5);
        let reply = encode_wlan_event(DEXONPC_CHANNEL, DEXONPC_CONN_RESP_FAIL, &[&extra]);
        let mut transport = FakeTransport::new([reply.clone().into_bytes()]);
        let err = exchange_conn_req(&mut transport, DEXONPC_CHANNEL, &[&extra]).expect_err("fail");
        assert_eq!(
            err,
            DexonpcError::RespFail {
                received: reply.clone()
            }
        );
        assert!(err.to_string().contains(&reply));
    }
}
