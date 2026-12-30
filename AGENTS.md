# dex-on-mac

Cliente DeX-on-PC em Rust (ConnProt + `conn_gadget`) a partir do DMG
Samsung DeX for Mac 2.4.0.21. Edition 2021. Crate `fake` 2 nos testes.

## Caveats

- HDMI DualMode (HPD / DP Alt Mode) is a different path. This crate talks USB
  gadget `conn_gadget`.
- One UI 8 scrcpy `--new-display` / ScrcpyDeX is a different protocol. S9+ is
  One UI 2.5.
- Do not run `Install Samsung DeX.pkg` or load `ssuddrv.kext`. User-space USB
  uses `nusb` (`NusbEnumerator` / `open_first_gadget`), not `/dev/ssusbcon`.
  Do not open bulk or send CSSVC from unit tests. CLI `open`, `bulk`,
  `attach` and `handshake` claim `conn_gadget` only (ADB 0xFF/0x42/1 stays
  free); `bulk`, `attach` and `handshake` talk to the live phone.
- Official Mac DeX stack: `Samsung DeX.app` → TCP ConnProt `127.0.0.1:5000` →
  `ss_conn_service2` → USB bulk → phone. DEXONPC overlay splits: WLAN TCP
  ASCII `/&%` (`DEXONPC_CONN_*`) vs loopback `:50912` ConnProt
  (`AppStartSender::sendDopStart`). KMS/HID stays out of this crate slice.
- Header: 12-byte LE `CONN` (`0x4E4E4F43`) + revision + size. Evidence Ghidra
  `ConnProtBuildHeader` in thin arm64 `ss_conn_lib2.dylib`.
- S9+ VID/PID `04e8:6860` sits in the installer wireless window `0x6800..=0x68ff`.
  Exception PID `0x6872` is rejected.
- Live `connection tcp 5000` returns `status=0 cfg=1 port=0 client_port=0`;
  operation 3 (bidirectional) returns status 6. The phone also sends
  `DeviceAttachInd` (rev 13, 0x10 bytes, kind 3) asynchronously on bulk; the
  CLI wraps the transport in `DeviceAttachDemux` to drop those queued frames.
- Live data tunnel (issue 33): after ConnectionOpen the phone only creates the
  TCP connection on `ConnectReq` (empty IpAddr, Port = local connection id
  1000). It connects to `127.0.0.1:<config.port>` and returns its connection id
  in `ConnectRsp.port` (live: `status=0 result=0 port=1003`). DataReq sport
  @0x20 = sender connection id, dport @0x24 = receiver connection id (u16
  lookup, not the TCP port); `data tcp 19999 hello` got `data rsp status=0
  message_length=71` and the phone echoed a DataReq payload. No listener gives
  `ConnectRsp status=4 result=111`.
- AppStartSender (`src/dop_start.rs`, issue 35): `startSending` block repeats
  `sendDopStart` at most `0x79` = 121 times with 0.5 s sleep; AppTag
  `dop pc app start | HH:mm:ss`; stops on phone APP_ATTACHED_IND with AppTag
  `dex live device app start` padded with spaces to 256 bytes. Phone DeXonPC
  1.3.01.1: `DOPUsbStateReceiver` -> `DOPService` -> `ConnDaemonHandler` local
  socket (Version + SetMode, waits the `dop pc app start` tag) ->
  `startAsSource` starts `MainServer` TCP 15000 and `startIndicate`. In the
  30/12/2026 live test `DOPService` was not running, so live `dop-start` is
  pending (issue 35).
- Always `adb -s` when talking to the S9+. Do not `adb kill-server`. Do not
  touch HY300 `daemon12138`.
- Do not echo postinstall telemetry credentials from the DMG.

## Code style

- Functions: 4-20 lines. Split if longer.
- Files: under 500 lines. Split by responsibility.
- One thing per function, one responsibility per module (SRP).
- Names: specific and unique. Avoid `data`, `handler`, `Manager`.
- Types: explicit. Public APIs get rustdoc.
- Early returns over nested ifs. Max 2 levels of indentation for control flow.
- Exception messages must include the offending value and expected shape.

## Comments

- Keep intent/provenance comments (Ghidra evidence ids, installer script).
- Write WHY, not WHAT.

## Tests

- Tests run with a single command: `cargo test`
- Every new function gets a test. Bug fixes get a regression test.
- Crate `fake` for VID/PID/magic fuzz. Do not talk to a live phone in unit tests.
- Tests must be F.I.R.S.T: fast, independent, repeatable,
  self-validating, timely.

## Structure

- `src/header.rs` ConnProt 12-byte stack header
- `src/message.rs` revision/kind enums + VersionReq encoder
- `src/codec.rs` SetMode/Version/KeepAlive/DeviceScan wire codecs
- `src/connect.rs` ConnectReq/Rsp (cfgId, IpAddr 16-byte slot, Port) + `connect_connection()`, `format_connect_rsp`
- `src/device_add.rs` DeviceAddInd (revision 7, 0x1e8, kind 3; 64-byte slots, VID/PID, serial)
- `src/device_attach.rs` DeviceAttachInd (revision 13, 0x10, kind 3) async phone indication
- `src/indication_demux.rs` `DeviceAttachDemux<T>` skips queued DeviceAttachInd on recv
- `src/device_info.rs` DeviceInfoRsp (revision 9, 0xd8; Suid @0x18, Model @0x58, Daemon @0x98)
- `src/attach.rs` USB DeviceInitiate slice: Version → DeviceInfo → HostAttached over ConnTransport
- `src/config.rs` ConnConfiguration (54-byte wire body) + ExchangeConfigReq/Rsp (rev 22, 0x4a/0x4e)
- `src/exchange.rs` ExchangeConfig → ActivateConfig (rev 23) → KeepAlive (rev 10) after attach; status errors abort
- `src/connection_open.rs` ConnectionOpen (rev 20) 0x74/0x24 + ConnectionParam (28 bytes: OS, 6 TCP/17 UDP, ports)
- `src/data.rs` DataReq (rev 5, 0x38 + payload; sport/dport = connection ids) / DataResp (0x20) + `send_data()`
- `src/usb_frame.rs` USB bulk ConnProt frame (12-byte header, min length 16; CSSVC is debug tag)
- `src/handshake.rs` ConnProt handshake over injectable FakeTransport
- `src/dexonpc.rs` DEXONPC overlay: WLAN `/&%` CONN_REQ/RESP + 50912 sendDopStart + AppTag constants (`dop pc app start`, `dex live device app start`), `format_hms()`
- `src/dop_start.rs` AppStartSender loop: 121 × 0.5 s VersionReq -> VersionRsp -> APP_ATTACHED_IND until phone `dex live device app start`
- `src/samsung_usb.rs` VID/PID filter + `vid:pid` parser
- `src/usb_scan.rs` USB scan: FakeEnumerator + nusb, conn_gadget hits only
- `src/usb_bulk.rs` claim conn_gadget bulk IN/OUT from descriptors (`select_gadget_bulk`)
- `src/usb_xfer.rs` ConnProt send/recv on bulk: FakeBulk + NusbBulkTransport (4 KB, pollster, 2 s timeout)
- `src/bulk_reply.rs` parse/format bulk ConnProt replies (BulkReplyError, VersionRsp)
- `src/bulk_trace.rs` RecordedTransport tx/rx frame transcript + `format_bulk_frame`
- `src/conn_gadget.rs` USB interface matcher 0xFF/0x40/0x02
- `src/main.rs` CLI `identify` / `scan` / `open` / `bulk` / `attach` / `connection <tcp|udp> <port> [client_port]` / `data <tcp|udp> <port> <texto>` (ConnectionOpen -> ConnectReq -> DataReq) / `dop-start [HH:MM:SS]` / `handshake [ip] [port]`; `DeviceAttachDemux` around `RecordedTransport`

## Formatting

- `cargo fmt`. Don't discuss style.
- CI: `.github/workflows/ci.yml` runs `cargo fmt --check` then `cargo test`.
