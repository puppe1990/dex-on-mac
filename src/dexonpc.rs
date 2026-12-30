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
/// APP_ATTACHED_IND size from sendDopStart template `0x100272630` (`Length 0x110`).
pub const APP_ATTACHED_IND_LEN: usize = 0x110;
const APP_TAG_OFF: usize = 0x10;
const APP_TAG_LEN: usize = 256;
/// AppTag prefix CFString `0x1002fd2b8` → cstring `0x10025e9e6`.
pub const APP_TAG_PREFIX: &str = "dop pc app start | ";
/// `ConnDaemonHandler.PC_APP_START_STRING` (DeXonPC 1.3.01.1): the phone looks
/// for this substring in `processAppStartAllRcvData`.
pub const PC_APP_START_STRING: &str = "dop pc app start";
/// `ConnDaemonHandler.DEVICE_APP_START_STRING`: AppTag the phone sends in its
/// own APP_ATTACHED_IND from `startIndicate` (right-padded with spaces to 256).
pub const DEVICE_APP_START_STRING: &str = "dex live device app start";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAttachedInd {
    pub app_tag: String,
}

fn map_header_error(err: crate::header::HeaderError) -> crate::codec::CodecError {
    match err {
        crate::header::HeaderError::Truncated { got, expected } => {
            crate::codec::CodecError::Truncated { got, expected }
        }
        crate::header::HeaderError::BadMagic { got } => crate::codec::CodecError::BadMagic { got },
        crate::header::HeaderError::SizeBelowHeader { size } => {
            crate::codec::CodecError::WrongSize {
                got: size,
                expected: APP_ATTACHED_IND_LEN as u32,
            }
        }
    }
}

fn require_app_attached_shape(
    header: crate::header::ConnStackHeader,
) -> Result<(), crate::codec::CodecError> {
    if header.revision != crate::message::MessageRevision::AppAttachedInd {
        return Err(crate::codec::CodecError::WrongRevision {
            got: header.revision.to_u32(),
            expected: crate::message::MessageRevision::AppAttachedInd.to_u32(),
        });
    }
    if header.size != APP_ATTACHED_IND_LEN as u32 {
        return Err(crate::codec::CodecError::WrongSize {
            got: header.size,
            expected: APP_ATTACHED_IND_LEN as u32,
        });
    }
    Ok(())
}

fn require_app_attached_kind(bytes: &[u8]) -> Result<(), crate::codec::CodecError> {
    let kind = crate::codec::read_u32(bytes, crate::header::HEADER_LEN);
    if kind != crate::message::MessageKind::Indication.to_u32() {
        return Err(crate::codec::CodecError::WrongKind {
            got: kind,
            expected: crate::message::MessageKind::Indication.to_u32(),
        });
    }
    Ok(())
}

fn parse_app_attached_header(bytes: &[u8]) -> Result<(), crate::codec::CodecError> {
    if bytes.len() < APP_ATTACHED_IND_LEN {
        return Err(crate::codec::CodecError::Truncated {
            got: bytes.len(),
            expected: APP_ATTACHED_IND_LEN,
        });
    }
    let header = crate::header::ConnStackHeader::parse(bytes).map_err(map_header_error)?;
    require_app_attached_shape(header)?;
    require_app_attached_kind(bytes)
}

pub fn parse_app_attached_ind(bytes: &[u8]) -> Result<AppAttachedInd, crate::codec::CodecError> {
    parse_app_attached_header(bytes)?;
    Ok(AppAttachedInd {
        app_tag: crate::codec::read_cstring(&bytes[APP_TAG_OFF..APP_TAG_OFF + APP_TAG_LEN]),
    })
}

pub fn encode_app_attached_ind(ind: &AppAttachedInd) -> [u8; APP_ATTACHED_IND_LEN] {
    let mut bytes = [0u8; APP_ATTACHED_IND_LEN];
    let header = crate::header::ConnStackHeader::new(
        crate::message::MessageRevision::AppAttachedInd,
        APP_ATTACHED_IND_LEN as u32,
    )
    .expect("APP_ATTACHED_IND size 0x110 is above the 12-byte ConnProt header");
    bytes[..crate::header::HEADER_LEN].copy_from_slice(&header.encode());
    bytes[crate::header::HEADER_LEN..crate::header::HEADER_LEN + 4].copy_from_slice(
        &crate::message::MessageKind::Indication
            .to_u32()
            .to_le_bytes(),
    );
    crate::codec::write_cstring(
        &mut bytes[APP_TAG_OFF..APP_TAG_OFF + APP_TAG_LEN],
        &ind.app_tag,
        APP_TAG_LEN - 1,
    );
    bytes
}

/// AppTag built by `-[AppStartSender sendDopStart]`: prefix + `HH:mm:ss`.
pub fn pc_app_start_tag(hms: &str) -> String {
    format!("{APP_TAG_PREFIX}{hms}")
}

/// `HH:MM:SS` from seconds since midnight (wraps mod one day).
pub fn format_hms(seconds_since_midnight: u64) -> String {
    let day = seconds_since_midnight % 86_400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}

/// Phone check in `ConnDaemonHandler.processAppStartAllRcvData`.
pub fn is_pc_app_start_tag(tag: &str) -> bool {
    tag.contains(PC_APP_START_STRING)
}

/// Matches the phone's right-padded `dex live device app start` AppTag.
pub fn is_device_app_start_tag(tag: &str) -> bool {
    tag.trim_end_matches(|c| c == ' ' || c == '\0') == DEVICE_APP_START_STRING
}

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

/// `AppStartSender::sendDopStart`: VersionReq request_id 1, recv VersionRsp, send APP_ATTACHED_IND.
pub fn send_dop_start<T: crate::handshake::ConnTransport>(
    transport: &mut T,
    app_tag: &str,
) -> Result<crate::codec::VersionRsp, DexonpcError> {
    let req = crate::codec::encode_id_req(crate::codec::IdReq {
        revision: crate::message::MessageRevision::Version,
        request_id: 1,
    });
    transport.send(&req).map_err(map_transport)?;
    let reply = transport.recv().map_err(map_transport)?;
    let rsp = crate::codec::parse_version_rsp(&reply).map_err(|err| DexonpcError::Transport {
        detail: err.to_string(),
    })?;
    let ind = encode_app_attached_ind(&AppAttachedInd {
        app_tag: app_tag.to_string(),
    });
    transport.send(&ind).map_err(map_transport)?;
    Ok(rsp)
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
    fn pc_app_start_tag_appends_hms_after_pipe_prefix() {
        assert_eq!(pc_app_start_tag("10:55:00"), "dop pc app start | 10:55:00");
        assert!(is_pc_app_start_tag(&pc_app_start_tag("23:59:59")));
        assert!(!is_pc_app_start_tag("dex live device app start"));
    }

    #[test]
    fn format_hms_wraps_seconds_since_midnight() {
        assert_eq!(format_hms(0), "00:00:00");
        assert_eq!(format_hms(3661), "01:01:01");
        assert_eq!(format_hms(86_399), "23:59:59");
        assert_eq!(format_hms(86_400 + 61), "00:01:01");
    }

    #[test]
    fn device_app_start_tag_matches_phone_space_padding() {
        let padded = format!("{DEVICE_APP_START_STRING:<256}");
        assert_eq!(padded.len(), 256);
        assert!(is_device_app_start_tag(&padded));
        assert!(is_device_app_start_tag(DEVICE_APP_START_STRING));
        assert!(!is_device_app_start_tag(APP_TAG_PREFIX));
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

    fn le_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn app_attached_ind_is_272_bytes_with_256_byte_apptag() {
        let tag = format!("{APP_TAG_PREFIX}{}", fake_ascii(8));
        let mut bytes = [0u8; APP_ATTACHED_IND_LEN];
        bytes[0..4].copy_from_slice(&crate::header::CONN_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&12u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&(APP_ATTACHED_IND_LEN as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&3u32.to_le_bytes());
        let copy = tag.len().min(APP_TAG_LEN - 1);
        bytes[APP_TAG_OFF..APP_TAG_OFF + copy].copy_from_slice(&tag.as_bytes()[..copy]);
        let parsed = parse_app_attached_ind(&bytes).expect("parse");
        assert_eq!(bytes.len(), 0x110);
        assert_eq!(le_u32(&bytes, 4), 12);
        assert_eq!(le_u32(&bytes, 8), 0x110);
        assert_eq!(le_u32(&bytes, 12), 3);
        assert_eq!(parsed.app_tag, tag);
        assert!(parsed.app_tag.starts_with(APP_TAG_PREFIX));
    }

    #[test]
    fn encode_app_attached_ind_roundtrips_apptag() {
        let tag = format!("{APP_TAG_PREFIX}{}", fake_ascii(8));
        let bytes = encode_app_attached_ind(&AppAttachedInd {
            app_tag: tag.clone(),
        });
        assert_eq!(bytes.len(), 0x110);
        assert_eq!(le_u32(&bytes, 0), crate::header::CONN_MAGIC);
        assert_eq!(le_u32(&bytes, 4), 12);
        assert_eq!(le_u32(&bytes, 8), 0x110);
        assert_eq!(le_u32(&bytes, 12), 3);
        assert_eq!(parse_app_attached_ind(&bytes).expect("parse").app_tag, tag);
    }

    #[test]
    fn send_dop_start_sends_version_then_app_attached() {
        let tag = format!("{APP_TAG_PREFIX}{}", fake_ascii(8));
        let version = fake_ascii(6);
        let rsp = crate::codec::VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 17,
            version: version.clone(),
        };
        let mut transport = FakeTransport::new([crate::codec::encode_version_rsp(&rsp).to_vec()]);
        let got = send_dop_start(&mut transport, &tag).expect("dop start");
        assert_eq!(got, rsp);
        let sent = transport.sent();
        assert_eq!(sent.len(), 2);
        let version_req =
            crate::codec::parse_id_req(&sent[0], crate::message::MessageRevision::Version)
                .expect("version req");
        assert_eq!(version_req.request_id, 1);
        assert_eq!(parse_app_attached_ind(&sent[1]).expect("ind").app_tag, tag);
    }
}
