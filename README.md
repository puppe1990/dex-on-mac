# dex-on-mac

Samsung DeX-on-PC client for macOS, reconstructed from the official Samsung
DeX for Mac **2.4.0.21** installer (`SamsungDeXSetupMac.dmg`).

The S9+ (SM-G9650, `04e8:6860`) speaks `conn_gadget` + ConnProt. This slice
covers the header, the installer USB filter, the gadget vendor interface, the
bulk pair claim, ConnProt over bulk, and the `handshake` CLI with trace.

## Current slice

- ConnProt header, 12-byte LE: magic `CONN` (`0x4E4E4F43`), revision, size
- VID/PID filter copied from `ConnectSamsungDevice.sh`
- USB interface `conn_gadget`: class `0xFF`, subclass `0x40`, protocol `2`
- CLI `identify`, `scan`, `open`, `bulk`, `attach` (initiate through Activate) and `handshake [ip] [port]`

ConnProt codecs in this slice: SetMode, Version, KeepAlive, DeviceScan, Connect,
DeviceAddInd (sizes 0x18 / 0x14 / 0x60 / 0x2c / 0x34 / 0x1e8 from the
`ss_conn_lib2.dylib` Evidence). DeviceAddInd indication: 3 strings of 64 bytes,
VID/PID at 0xd0/0xd2, 256-byte serial, five ints at 0x1d4.

The gadget USB bulk (`ss_conn_service2` `ConnSvc_USB_OnReadMessageHeader`)
carries the same ConnProt: 12-byte CONN + MessageId + MessageLength, payload
`MessageLength-0xc`, MessageType at 0xc, minimum MessageLength 16
(`Connsvc_Service_IsValidate`). CSSVC is the `DlSetDebugParameter` tag in
`Connsvc_Settings_ConfigRead`, not wire magic.

ConnProt handshake over an injectable `ConnTransport` (in-memory
`FakeTransport`): SetMode → Version → DeviceScan → DeviceAddInd → Connect →
KeepAlive. `request_id` comes from `fake`. Nonzero status in ConnectRsp aborts
(`HandshakeError::ConnectFailed`).

The DEXONPC overlay (`src/dexonpc.rs`) has two wires from the `Samsung DeX`
Mach-O:

- WLAN TCP (`WLanDiscoverManager`): ASCII fields joined by `/&%`, event at
  index 1 (`DEXONPC_CONN_REQ` / `DEXONPC_CONN_RESP_OK` /
  `DEXONPC_CONN_RESP_FAIL`). Channel `COM.SEC.ANDROID.APP.DEXONPC`. `RESP_FAIL`
  becomes `DexonpcError::RespFail` with the received string.
- Loopback 50912 (`AppStartSender::sendDopStart`): ConnProt VersionReq
  (`request_id` 1) + VersionRsp 0x60 + APP_ATTACHED_IND (MessageId 12, 0x110
  bytes, 256-byte AppTag prefixed `dop pc app start | `). `src/dop_start.rs`
  reproduces the host loop below.

AppStartSender loop (`src/dop_start.rs` + `src/dexonpc.rs`): the `startSending`
block (`0x1000ee04c`) repeats `sendDopStart` up to `0x79` (121) times with a
0.5 s sleep until `shouldStopSending`. Each attempt sends VersionReq (id 1),
reads VersionRsp and sends APP_ATTACHED_IND (rev 12, 0x110, kind 3) with
AppTag `dop pc app start | HH:mm:ss` (`pc_app_start_tag`, `format_hms`). The
loop stops when the phone's APP_ATTACHED_IND arrives with AppTag
`dex live device app start` right-padded with spaces to 256 bytes
(`is_device_app_start_tag`).

Phone side (`DeXonPC` 1.3.01.1 `DeXonPC.apk` from S9+):
`DOPUsbStateReceiver` starts `DOPService` on `USB_STATE`
connected+configured+conn_gadget; `DOPService.onStartCommand` calls
`ConnDaemonHandler.startConnDaemonInit` (LocalSocket to `ss_conn_daemon2`,
Version + SetMode, then reads a 272-byte APP_ATTACHED_IND and checks
`contains("dop pc app start")`). `DOPService.startAsSource` starts `MainServer`
(`ServerSocket`, port 15000 = app `MCCommunicator`) and
`ConnDaemonHandler.startIndicate` writes APP_ATTACHED_IND with
`dex live device app start` padded to 256 spaces. In the 30/12/2026 live test
the phone logged `Received APPATTACHED from Remote`, but `DOPService` was not
running so it did not answer. CLI `dop-start [HH:MM:SS]` repeats the host loop
(fake-tested; live pending issue 35).

USB scan (`src/usb_scan.rs`): injectable `UsbEnumerator`, `FakeEnumerator` in
tests (`fake` crate for the serial) and `NusbEnumerator` in the binary. `scan`
lists `04e8:6860` with `conn_gadget` 0xFF/0x40/0x02 and ignores PID `0x6872`
and pure ADB (0xFF/0x42/1).

USB bulk (`src/usb_bulk.rs`): `select_gadget_bulk` picks the `conn_gadget`
interface and the bulk IN/OUT pair from the descriptors (`GetPipe` kUSBBulk +
direction). Live S9+ (`mtp,conn_gadget,adb`): interface **3**, OUT **`0x03`**,
IN **`0x85`**. CLI `open` claims only that interface. Tests use fake
descriptors; they never send CSSVC.

ConnProt over bulk (`src/usb_xfer.rs`, `src/bulk_reply.rs`,
`src/bulk_trace.rs`): `FakeBulk` implements `ConnTransport` in memory
(VersionReq/VersionRsp roundtrip and the whole handshake) and
`NusbBulkTransport` uses `nusb::Interface` with `pollster::block_on` over
`TransferFuture`, 4 KB bulk IN (`GadgetTransferSize`) with a 2 s timeout
(`BULK_IN_TIMEOUT`). `TransferError`, short OUT or timeout become
`HandshakeError::Transport`. `RecordedTransport` records every tx/rx frame
(`bulk tx|rx revision= length= kind=`). CLI `bulk` sends one VersionReq
(`request_id` 1); `handshake [ip] [port]` runs `handshake()` with default
config `127.0.0.1:5000` and prints the trace.

Live S9+ `handshake`: SetModeRsp, VersionRsp (`2.17.2.0`) and DeviceScanRsp
reply; `DeviceAddInd` never comes (it is ConnLib Wi-Fi discovery) and the CLI
stops at that step's timeout. `ConnectReq` in `ss_conn_service2` only goes out
after the phone opens TCP to the host (`Connsvc_Data_Tcp_OnAccept`).

USB attach (`src/attach.rs` + `src/device_info.rs`): follows
`Connsvc_USB_DeviceInitiate` after Version: `DeviceInfoReq` → `DeviceInfoRsp`
(rev 9, 0xd8: status @0x14, Suid @0x18, Model @0x58, Daemon file version @0x98)
→ `HostAttachedReq` → StatusRsp rev 11. Live S9+: model `SM-G9650`, daemon
`2.17.2.0`, host attached `status=0`.

Config (`src/config.rs` + `src/exchange.rs`): `ExchangeConfigReq` (rev 22,
0x4a: 54-byte config = u16 `UsbDeviceOSType` + 13 u32 named by the
`Connsvc_USB_ExchangeConfiguration` logs) → `ExchangeConfigRsp` (0x4e: status
@0x14, config @0x18) → `ActivateConfigReq` (rev 23, 0x14) → StatusRsp rev 23.
Nonzero status becomes `HandshakeError::ExchangeFailed` / `ActivateFailed`.
`keep_alive()` sends `KeepAliveReq` (rev 10, 0x14, request_id 6) → StatusRsp
rev 10 (`KeepAliveFailed`). CLI `attach` runs through KeepAlive. Live S9+:
`exchange status=0`, config `ostype=4 keepalive_ms=3000 usb_buffer=4095
socket_buffer=4095 ...`, `activate status=0`, `keepalive status=0`.

ConnectionOpen (`src/connection_open.rs`): `ConnectionOpenReq` (rev 20, 0x74:
request_id @0x10, CfgId @0x14, Suid 64-byte @0x18, `_CONN_CONNECTION_PARAM` 28
bytes @0x58: header `0x001c0101`, Operation 2/3, IpFamily 4, Protocol 6 TCP /
17 UDP, Port, DynamicPort, ClientPort) → `ConnectionOpenRsp` (0x24: status
@0x14, CfgId @0x18, ResponsePort @0x1c, ResponseClientPort @0x20). Nonzero
status becomes `HandshakeError::ConnectionOpenFailed`. CLI `connection
<tcp|udp> <port> [client_port]` runs the initiate and sends a ConnectionOpenReq.
Operation 1 is listen, 2 connect, 3 bidirectional (`USBConnection` inits in
the app binary).

Live S9+ `connection tcp 5000`: the 7-exchange initiate plus ConnectionOpen
replied `connection rsp status=0 cfg=1 port=0 client_port=0`. `connection tcp
5000 5001` (operation 3, bidirectional) replied `ConnectionOpenRsp status 6
abortou`. A run right after a successful open read a queued `DeviceAttachInd`
(rev 13, 16 bytes, kind 3, phone-initiated) instead of `VersionRsp`; the CLI
now drops it with `DeviceAttachDemux`.

Live `data tcp 19999 hello` against a `nc` echo listener on the phone
(30/12/2026, issue 33): `connect rsp status=0 result=0 cfg=1 ip=127.0.0.1
port=1003`, then `data rsp status=0 message_length=71 network_error=0`
(0x38 + 15 bytes). The phone echoed a DataReq `id=3 sport=1003 dport=1000
rqport=19999 rsport=0` with the payload. With no listener on port 5000 the
ConnectRsp is `status=4 result=111` (ECONNREFUSED).

Indication demux (`src/indication_demux.rs` + `src/device_attach.rs`): the
phone pushes `DeviceAttachInd` (rev 13, 0x10 bytes, kind 3) asynchronously;
`DeviceAttachDemux<T>` drops it on `recv` so the next exchange does not read
`WrongRevision { got: 13, expected: 2 }`. The CLI wraps `RecordedTransport`
in the demux.

Still out: live `dop-start` validation (phone `DOPService` must be running,
issue 35), receiving phone `DataReq` and answering `DataResp` in the CLI,
periodic KeepAlive timer, RTP/video, phone-initiated ExchangeConfigReq,
KMS/HID, H.264 video.

Data tunnel codecs (`src/data.rs` + `src/connect.rs`): `DataReq` (rev 5, kind 1,
size 0x38 + payload: request_id @0x10, protocol @0x14, CfgId @0x18, IpFamily
@0x1c, sport @0x20 = sender connection id, dport @0x24 = receiver connection
id (u16 compared with connection+0x4 in `Connsvc_Data_Tcp_ConnectionFind`),
rqport @0x28 = config.port, rsport @0x2c = config listen port, data offset
@0x30 = 0x38, data length @0x34, payload @0x38) and `DataResp` (rev 5, kind 2,
0x20: status @0x14, message_length/Byte_transferred @0x18, network_error
@0x1c). Nonzero status becomes `HandshakeError::DataFailed`.

`connect_connection()` (`src/connect.rs`) sends `ConnectReq` after
`ConnectionOpen` with CfgId, an empty IpAddr and `Port` = local connection id
(1000, from `Connsvc_Data_Tcp_ConnectionNew`). The phone connects to
`127.0.0.1:<config.port>` (the `Port` from `ConnectionOpenReq`), stores the
peer id and returns its own connection id in `ConnectRsp.port`; nonzero status
becomes `HandshakeError::ConnectFailed`. CLI `data <tcp|udp> <port> <texto>`
runs the initiate, ConnectionOpenReq (operation 2, cfg id 1), ConnectReq
(local id 1000), one DataReq (sport 1000, dport = `ConnectRsp.port`,
rqport = port, rsport 0) and prints ConnectRsp + DataResp.

Do not install the official PKG or load the `ssud` kext (SIP). HDMI DualMode and
One UI 8 virtual DeX / scrcpy `--new-display` are different protocols.

## Tests

```bash
cargo test
cargo fmt --check
```

CI on GitHub Actions: `cargo fmt --check` and `cargo test` on `ubuntu-latest`.

## CLI

```bash
cargo run -- identify 04e8:6860
cargo run -- scan
cargo run -- open
cargo run -- bulk
cargo run -- attach
cargo run -- connection tcp 5000
cargo run -- data tcp 5000 hello
cargo run -- dop-start 12:34:56
cargo run -- handshake
```
