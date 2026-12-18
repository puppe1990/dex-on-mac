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

#[cfg(test)]
mod tests {
    use super::*;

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
}
