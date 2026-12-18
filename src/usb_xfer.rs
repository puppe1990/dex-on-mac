//! ConnProt send/recv on a claimed conn_gadget bulk pair.

use std::future::Future;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use nusb::transfer::{RequestBuffer, TransferError};
use nusb::Interface;

use crate::handshake::{ConnTransport, FakeTransport, HandshakeError};
use crate::usb_bulk::GadgetBulk;

/// Default `Settings.UsbGadgetTransferSize` from `ss_conn_service2` (4 KB).
/// nusb bulk IN length must be a multiple of wMaxPacketSize (512 on the S9+).
pub const GADGET_TRANSFER_SIZE: usize = 4096;

/// Quanto o CLI espera por um frame bulk IN antes de desistir.
pub const BULK_IN_TIMEOUT: Duration = Duration::from_secs(2);

pub struct NusbBulkTransport {
    interface: Interface,
    bulk_out: u8,
    bulk_in: u8,
}

impl NusbBulkTransport {
    pub fn new(interface: Interface, bulk: GadgetBulk) -> Self {
        Self {
            interface,
            bulk_out: bulk.bulk_out,
            bulk_in: bulk.bulk_in,
        }
    }
}

fn usb_transport_error(err: TransferError) -> HandshakeError {
    HandshakeError::Transport {
        detail: format!("USB bulk transfer: {err}"),
    }
}

fn require_full_out(actual: usize, expected: usize) -> Result<(), HandshakeError> {
    if actual != expected {
        return Err(HandshakeError::Transport {
            detail: format!("bulk OUT wrote {actual} of {expected} bytes"),
        });
    }
    Ok(())
}

fn bulk_timeout_error(endpoint: u8, timeout: Duration) -> HandshakeError {
    HandshakeError::Transport {
        detail: format!("bulk IN {endpoint:#04x} timeout after {timeout:?}"),
    }
}

/// Desiste depois de `timeout`; no timeout a thread fica presa no transfer
/// até o nusb completar (o CLI sai logo em seguida).
fn wait_with_timeout<F, T>(future: F, timeout: Duration) -> Option<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = done_tx.send(pollster::block_on(future));
    });
    done_rx.recv_timeout(timeout).ok()
}

impl ConnTransport for NusbBulkTransport {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        let transfer = self.interface.bulk_out(self.bulk_out, bytes.to_vec());
        let sent = pollster::block_on(transfer)
            .into_result()
            .map_err(usb_transport_error)?;
        require_full_out(sent.actual_length(), bytes.len())
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        let buffer = RequestBuffer::new(GADGET_TRANSFER_SIZE);
        let transfer = self.interface.bulk_in(self.bulk_in, buffer);
        let completion = wait_with_timeout(transfer, BULK_IN_TIMEOUT)
            .ok_or_else(|| bulk_timeout_error(self.bulk_in, BULK_IN_TIMEOUT))?;
        completion.into_result().map_err(usb_transport_error)
    }
}

pub struct FakeBulk {
    inner: FakeTransport,
}

impl FakeBulk {
    pub fn new(inbound: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            inner: FakeTransport::new(inbound),
        }
    }

    pub fn sent(&self) -> &[Vec<u8>] {
        self.inner.sent()
    }
}

impl ConnTransport for FakeBulk {
    fn send(&mut self, bytes: &[u8]) -> Result<(), HandshakeError> {
        self.inner.send(bytes)
    }

    fn recv(&mut self) -> Result<Vec<u8>, HandshakeError> {
        self.inner.recv()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bulk_trace::RecordedTransport;
    use crate::codec::{
        encode_status_rsp, encode_version_rsp, parse_version_rsp, StatusRsp, VersionRsp,
        SERVICE_MODE_USB,
    };
    use crate::connect::{encode_connect_rsp, ConnectRsp};
    use crate::device_add::{encode_device_add_ind, DeviceAddInd};
    use crate::handshake::{handshake, HandshakeConfig};
    use crate::message::{encode_version_req, MessageRevision};
    use crate::usb_frame::parse_usb_frame;
    use fake::{Fake, Faker};

    #[test]
    fn fake_bulk_roundtrips_version_req_frame() {
        let request_id: u32 = Faker.fake();
        let req = encode_version_req(request_id);
        let rsp = encode_version_rsp(&VersionRsp {
            request_id,
            status: 0,
            major: 2,
            minor: 4,
            version: "2.4.0.21".into(),
        })
        .to_vec();
        let mut bulk = FakeBulk::new([rsp.clone()]);
        crate::handshake::ConnTransport::send(&mut bulk, &req).expect("send");
        assert_eq!(bulk.sent(), &[req.to_vec()]);
        let got = crate::handshake::ConnTransport::recv(&mut bulk).expect("recv");
        assert_eq!(got, rsp);
        let frame = parse_usb_frame(&req).expect("frame");
        assert_eq!(frame.message_id, crate::message::MessageRevision::Version);
        let parsed = parse_version_rsp(&got).expect("version");
        assert_eq!(parsed.request_id, request_id);
    }

    #[test]
    fn gadget_transfer_size_is_four_kilobytes() {
        assert_eq!(GADGET_TRANSFER_SIZE, 4096);
        assert_eq!(GADGET_TRANSFER_SIZE % 512, 0);
    }

    #[test]
    fn nusb_transfer_error_becomes_transport_detail() {
        let err = usb_transport_error(TransferError::Stall);
        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: "USB bulk transfer: endpoint STALL condition".into()
            }
        );
    }

    #[test]
    fn short_bulk_out_write_becomes_transport_detail() {
        let err = require_full_out(3, 20).expect_err("short write");
        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: "bulk OUT wrote 3 of 20 bytes".into()
            }
        );
        assert_eq!(require_full_out(20, 20), Ok(()));
    }

    fn fake_ascii(len: usize) -> String {
        (0..len)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect()
    }

    fn fake_device_add_ind() -> Vec<u8> {
        encode_device_add_ind(&DeviceAddInd {
            slot_a: fake_ascii(4),
            slot_b: fake_ascii(4),
            slot_c: fake_ascii(4),
            vid: 0x04e8,
            pid: 0x6860,
            serial: fake_ascii(8),
            extra: [0; 5],
        })
        .to_vec()
    }

    fn fake_handshake_cfg() -> HandshakeConfig {
        HandshakeConfig {
            service_mode: SERVICE_MODE_USB,
            set_mode_id: Faker.fake(),
            version_id: Faker.fake(),
            device_scan_id: Faker.fake(),
            connect_id: Faker.fake(),
            keep_alive_id: Faker.fake(),
            cfg_id: Faker.fake(),
            ip: "192.168.0.1".into(),
            port: (1..65535).fake(),
        }
    }

    fn handshake_replies(cfg: &HandshakeConfig) -> Vec<Vec<u8>> {
        vec![
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::SetMode,
                request_id: cfg.set_mode_id,
                status: 0,
            })
            .to_vec(),
            encode_version_rsp(&VersionRsp {
                request_id: cfg.version_id,
                status: 0,
                major: 2,
                minor: 4,
                version: "2.4.0.21".into(),
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::DeviceScan,
                request_id: cfg.device_scan_id,
                status: 0,
            })
            .to_vec(),
            fake_device_add_ind(),
            encode_connect_rsp(&ConnectRsp {
                request_id: cfg.connect_id,
                status: 0,
                result: 0,
                cfg_id: cfg.cfg_id,
                ip: cfg.ip.clone(),
                port: cfg.port,
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::KeepAlive,
                request_id: cfg.keep_alive_id,
                status: 0,
            })
            .to_vec(),
        ]
    }

    #[test]
    fn handshake_runs_over_fake_bulk() {
        let cfg = fake_handshake_cfg();
        let mut bulk = FakeBulk::new(handshake_replies(&cfg));

        handshake(&mut bulk, &cfg).expect("handshake over FakeBulk");

        assert_eq!(bulk.sent().len(), 5);
        let version_req =
            crate::codec::parse_id_req(&bulk.sent()[1], MessageRevision::Version).expect("req");
        assert_eq!(version_req.request_id, cfg.version_id);
    }

    #[test]
    fn wait_with_timeout_returns_none_for_slow_future() {
        let slow = async {
            std::thread::sleep(std::time::Duration::from_millis(200));
            7u32
        };
        assert_eq!(
            wait_with_timeout(slow, std::time::Duration::from_millis(10)),
            None
        );
    }

    #[test]
    fn wait_with_timeout_returns_value_for_fast_future() {
        let fast = async { 7u32 };
        assert_eq!(
            wait_with_timeout(fast, std::time::Duration::from_secs(1)),
            Some(7)
        );
    }

    #[test]
    fn bulk_timeout_error_names_endpoint_and_duration() {
        let err = bulk_timeout_error(0x85, BULK_IN_TIMEOUT);
        assert_eq!(
            err,
            HandshakeError::Transport {
                detail: format!("bulk IN 0x85 timeout after {BULK_IN_TIMEOUT:?}")
            }
        );
    }

    #[test]
    fn recorded_transport_logs_handshake_tx_and_rx_frames() {
        let cfg = fake_handshake_cfg();
        let mut traced = RecordedTransport::new(FakeBulk::new(handshake_replies(&cfg)));

        handshake(&mut traced, &cfg).expect("handshake over RecordedTransport");

        let expected: Vec<String> = [
            "bulk tx revision=1 length=24 kind=1",
            "bulk rx revision=1 length=24 kind=2",
            "bulk tx revision=2 length=20 kind=1",
            "bulk rx revision=2 length=96 kind=2",
            "bulk tx revision=6 length=20 kind=1",
            "bulk rx revision=6 length=24 kind=2",
            "bulk rx revision=7 length=488 kind=3",
            "bulk tx revision=3 length=44 kind=1",
            "bulk rx revision=3 length=52 kind=2",
            "bulk tx revision=10 length=20 kind=1",
            "bulk rx revision=10 length=24 kind=2",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(traced.transcript(), expected.as_slice());
    }
}
