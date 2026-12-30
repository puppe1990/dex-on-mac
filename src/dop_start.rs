//! `-[AppStartSender startSending]` loop reconstructed from `Samsung DeX` 2.4.0.21.
//!
//! Evidence: `-[AppStartSender sendDopStart]` @ 0x1000edac4 sends VersionReq
//! (request_id 1), reads VersionRsp (0x60) and sends APP_ATTACHED_IND (rev 12,
//! 0x110, kind 3) with AppTag `dop pc app start | HH:mm:ss`. The block
//! `___30-[AppStartSender startSending]_block_invoke` @ 0x1000ee04c repeats it
//! at most `0x79` (121) times sleeping 0.5 s until `shouldStopSending` is set.
//! Phone side (`DeXonPC` 1.3.01.1): `ConnDaemonHandler.startConnDaemonInit`
//! waits for the `dop pc app start` tag and `DOPService.startAsSource` answers
//! via `ConnDaemonHandler.startIndicate` with APP_ATTACHED_IND AppTag
//! `dex live device app start` padded with spaces to 256 bytes; then
//! `MainServer` listens on TCP 15000 for the host tunnel.

use std::time::Duration;

use crate::codec::{encode_id_req, parse_version_rsp, IdReq};
use crate::dexonpc::{
    encode_app_attached_ind, is_device_app_start_tag, parse_app_attached_ind, pc_app_start_tag,
    AppAttachedInd,
};
use crate::handshake::{ConnTransport, HandshakeError};
use crate::message::MessageRevision;

/// `iVar1 == 0x79` in the AppStartSender block: 121 attempts (60 s at 0.5 s).
pub const MAX_DOP_START_ATTEMPTS: u32 = 0x79;
/// `[NSThread sleepForTimeInterval:0.5]` (`0x3fe0000000000000`).
pub const DOP_START_INTERVAL: Duration = Duration::from_millis(500);
const VERSION_REQUEST_ID: u32 = 1;
const MAX_FRAMES_BEFORE_REPLY: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DopStartConfig {
    pub max_attempts: u32,
    pub interval: Duration,
}

impl Default for DopStartConfig {
    fn default() -> Self {
        Self {
            max_attempts: MAX_DOP_START_ATTEMPTS,
            interval: DOP_START_INTERVAL,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DopStartOutcome {
    pub attempts: u32,
    pub device_app_started: bool,
    pub device_tag: Option<String>,
}

enum ReplyStep {
    Version,
    DeviceStarted(String),
}

/// Tries `sendDopStart` repeatedly until the phone's `dex live device app
/// start` APP_ATTACHED_IND arrives, `shouldStopSending` would fire, or
/// `max_attempts` is reached. `now_hms` and `sleep` are injected for tests.
pub fn dop_start_loop<T, F, S>(
    transport: &mut T,
    cfg: &DopStartConfig,
    mut now_hms: F,
    mut sleep: S,
) -> Result<DopStartOutcome, HandshakeError>
where
    T: ConnTransport,
    F: FnMut() -> String,
    S: FnMut(Duration),
{
    let mut attempts = 0;
    while attempts < cfg.max_attempts {
        attempts += 1;
        if let ReplyStep::DeviceStarted(tag) = send_version_and_read_reply(transport)? {
            return Ok(device_started(attempts, tag));
        }
        let tag = pc_app_start_tag(&now_hms());
        transport.send(&encode_app_attached_ind(&AppAttachedInd { app_tag: tag }))?;
        if attempts < cfg.max_attempts {
            sleep(cfg.interval);
        }
    }
    Ok(DopStartOutcome {
        attempts,
        device_app_started: false,
        device_tag: None,
    })
}

fn device_started(attempts: u32, tag: String) -> DopStartOutcome {
    DopStartOutcome {
        attempts,
        device_app_started: true,
        device_tag: Some(tag.trim().to_string()),
    }
}

fn send_version_and_read_reply<T: ConnTransport>(
    transport: &mut T,
) -> Result<ReplyStep, HandshakeError> {
    transport.send(&encode_id_req(IdReq {
        revision: MessageRevision::Version,
        request_id: VERSION_REQUEST_ID,
    }))?;
    read_version_or_device_start(transport)
}

fn read_version_or_device_start<T: ConnTransport>(
    transport: &mut T,
) -> Result<ReplyStep, HandshakeError> {
    for _ in 0..MAX_FRAMES_BEFORE_REPLY {
        let bytes = transport.recv()?;
        if let Ok(ind) = parse_app_attached_ind(&bytes) {
            if is_device_app_start_tag(&ind.app_tag) {
                return Ok(ReplyStep::DeviceStarted(ind.app_tag));
            }
            continue;
        }
        parse_version_rsp(&bytes).map_err(HandshakeError::Codec)?;
        return Ok(ReplyStep::Version);
    }
    Err(HandshakeError::Transport {
        detail: format!(
            "no VersionRsp or device APP_ATTACHED_IND in {MAX_FRAMES_BEFORE_REPLY} frames"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_version_rsp, parse_id_req, VersionRsp};
    use crate::dexonpc::DEVICE_APP_START_STRING;
    use crate::handshake::FakeTransport;

    fn version_rsp() -> Vec<u8> {
        encode_version_rsp(&VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 17,
            version: "2.17.2.0".into(),
        })
        .to_vec()
    }

    fn device_app_start_ind() -> Vec<u8> {
        let tag = format!("{DEVICE_APP_START_STRING:<256}");
        encode_app_attached_ind(&AppAttachedInd { app_tag: tag }).to_vec()
    }

    fn fast_cfg(max_attempts: u32) -> DopStartConfig {
        DopStartConfig {
            max_attempts,
            interval: DOP_START_INTERVAL,
        }
    }

    #[test]
    fn constants_match_app_start_sender_block() {
        assert_eq!(MAX_DOP_START_ATTEMPTS, 121);
        assert_eq!(DOP_START_INTERVAL, Duration::from_millis(500));
        let cfg = DopStartConfig::default();
        assert_eq!(cfg.max_attempts, MAX_DOP_START_ATTEMPTS);
        assert_eq!(cfg.interval, DOP_START_INTERVAL);
    }

    #[test]
    fn loop_stops_when_phone_sends_device_app_start() {
        let mut transport =
            FakeTransport::new(vec![version_rsp(), version_rsp(), device_app_start_ind()]);
        let mut sleeps = Vec::new();
        let mut ticks = 0u32;

        let out = dop_start_loop(
            &mut transport,
            &fast_cfg(5),
            || {
                ticks += 1;
                format!("10:00:0{}", ticks - 1)
            },
            |duration| sleeps.push(duration),
        )
        .expect("loop");

        assert_eq!(out.attempts, 3);
        assert!(out.device_app_started);
        assert_eq!(out.device_tag.as_deref(), Some(DEVICE_APP_START_STRING));
        assert_eq!(sleeps, vec![DOP_START_INTERVAL, DOP_START_INTERVAL]);
        assert_eq!(transport.sent().len(), 5);
        for sent in [
            &transport.sent()[0],
            &transport.sent()[2],
            &transport.sent()[4],
        ] {
            let req = parse_id_req(sent, MessageRevision::Version).expect("version req");
            assert_eq!(req.request_id, 1);
        }
        assert_eq!(
            parse_app_attached_ind(&transport.sent()[1])
                .expect("ind")
                .app_tag,
            "dop pc app start | 10:00:00"
        );
        assert_eq!(
            parse_app_attached_ind(&transport.sent()[3])
                .expect("ind")
                .app_tag,
            "dop pc app start | 10:00:01"
        );
    }

    #[test]
    fn loop_hits_max_attempts_without_device_reply() {
        let mut transport = FakeTransport::new(vec![version_rsp(), version_rsp()]);
        let mut sleeps = Vec::new();

        let out = dop_start_loop(
            &mut transport,
            &fast_cfg(2),
            || "11:22:33".into(),
            |duration| sleeps.push(duration),
        )
        .expect("loop");

        assert_eq!(out.attempts, 2);
        assert!(!out.device_app_started);
        assert_eq!(out.device_tag, None);
        assert_eq!(sleeps, vec![DOP_START_INTERVAL]);
        assert_eq!(transport.sent().len(), 4);
        assert_eq!(
            parse_app_attached_ind(&transport.sent()[1])
                .expect("ind")
                .app_tag,
            "dop pc app start | 11:22:33"
        );
    }

    #[test]
    fn loop_skips_other_app_attached_before_version_rsp() {
        let other = encode_app_attached_ind(&AppAttachedInd {
            app_tag: "outro app".into(),
        })
        .to_vec();
        let mut transport = FakeTransport::new(vec![other, version_rsp()]);

        let out = dop_start_loop(&mut transport, &fast_cfg(1), || "12:00:00".into(), |_| {})
            .expect("loop");

        assert_eq!(out.attempts, 1);
        assert!(!out.device_app_started);
        assert_eq!(transport.sent().len(), 2);
    }

    #[test]
    fn loop_propagates_no_reply_when_transport_runs_out() {
        let mut transport = FakeTransport::new(vec![]);

        let err = dop_start_loop(&mut transport, &fast_cfg(1), || "12:00:00".into(), |_| {})
            .expect_err("no reply");

        assert_eq!(err, HandshakeError::NoReply);
        assert_eq!(transport.sent().len(), 1);
    }

    #[test]
    fn loop_gives_up_after_eight_non_matching_indications() {
        let other = encode_app_attached_ind(&AppAttachedInd {
            app_tag: "outro app".into(),
        })
        .to_vec();
        let inbound: Vec<Vec<u8>> = (0..MAX_FRAMES_BEFORE_REPLY)
            .map(|_| other.clone())
            .collect();
        let mut transport = FakeTransport::new(inbound);

        let err = dop_start_loop(&mut transport, &fast_cfg(1), || "12:00:00".into(), |_| {})
            .expect_err("too many frames");

        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: "no VersionRsp or device APP_ATTACHED_IND in 8 frames".into()
            }
        );
    }
}
