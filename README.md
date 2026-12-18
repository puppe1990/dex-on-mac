# dex-on-mac

Cliente DeX-on-PC para macOS, reconstruído a partir do instalador oficial
Samsung DeX for Mac **2.4.0.21** (`SamsungDeXSetupMac.dmg`).

O S9+ (SM-G9650, `04e8:6860`) fala `conn_gadget` + ConnProt. Esta fatia cobre o
header, o filtro USB do instalador, a interface vendor do gadget, o claim do
par bulk, ConnProt no bulk e o CLI `handshake` com trace.

## Slice atual

- Header ConnProt 12 bytes LE: magic `CONN` (`0x4E4E4F43`), revision, size
- Filtro VID/PID copiado de `ConnectSamsungDevice.sh`
- Interface USB `conn_gadget`: classe `0xFF`, subclass `0x40`, protocol `2`
- CLI `identify`, `scan`, `open`, `bulk`, `attach` (initiate até Activate) e `handshake [ip] [port]`

Codecs ConnProt desta fatia: SetMode, Version, KeepAlive, DeviceScan, Connect,
DeviceAddInd (tamanhos 0x18 / 0x14 / 0x60 / 0x2c / 0x34 / 0x1e8 do Evidence
`ss_conn_lib2.dylib`). Indication DeviceAddInd: 3 strings de 64 bytes, VID/PID
em 0xd0/0xd2, serial 256 bytes, cinco ints em 0x1d4.

USB bulk do gadget (`ss_conn_service2` `ConnSvc_USB_OnReadMessageHeader`)
carrega o mesmo ConnProt: 12 bytes CONN + MessageId + MessageLength, payload
`MessageLength-0xc`, MessageType em 0xc, MessageLength mínima 16
(`Connsvc_Service_IsValidate`). CSSVC é o tag de `DlSetDebugParameter` em
`Connsvc_Settings_ConfigRead`, não magia no fio.

Handshake ConnProt sobre `ConnTransport` injetável (`FakeTransport` em
memória): SetMode → Version → DeviceScan → DeviceAddInd → Connect →
KeepAlive. `request_id` vem de `fake`. Status diferente de zero no
ConnectRsp aborta (`HandshakeError::ConnectFailed`).

Overlay DEXONPC (`src/dexonpc.rs`) tem dois fios do Mach-O `Samsung DeX`:

- WLAN TCP (`WLanDiscoverManager`): campos ASCII unidos por `/&%`, evento no
  índice 1 (`DEXONPC_CONN_REQ` / `DEXONPC_CONN_RESP_OK` /
  `DEXONPC_CONN_RESP_FAIL`). Canal `COM.SEC.ANDROID.APP.DEXONPC`. `RESP_FAIL`
  vira `DexonpcError::RespFail` com a string recebida.
- Loopback 50912 (`AppStartSender::sendDopStart`): ConnProt VersionReq
  (`request_id` 1) + VersionRsp 0x60 + APP_ATTACHED_IND (MessageId 12,
  0x110 bytes, AppTag 256 bytes com prefixo `dop pc app start | `).

Scan USB (`src/usb_scan.rs`): `UsbEnumerator` injetável, `FakeEnumerator` nos
testes (crate `fake` no serial) e `NusbEnumerator` no binário. `scan` lista
`04e8:6860` com `conn_gadget` 0xFF/0x40/0x02 e ignora PID `0x6872` e ADB puro
(0xFF/0x42/1).

Bulk USB (`src/usb_bulk.rs`): `select_gadget_bulk` escolhe a iface
`conn_gadget` e o par bulk IN/OUT pelos descritores (`GetPipe` kUSBBulk +
direção). Live S9+ (`mtp,conn_gadget,adb`): iface **3**, OUT **`0x03`**, IN
**`0x85`**. CLI `open` claima só essa iface. Testes usam descritores fake;
não mandam CSSVC.

ConnProt no bulk (`src/usb_xfer.rs`, `src/bulk_reply.rs`, `src/bulk_trace.rs`):
`FakeBulk` implementa `ConnTransport` em memória (roundtrip de
VersionReq/VersionRsp e o handshake inteiro) e `NusbBulkTransport` usa
`nusb::Interface` com `pollster::block_on` sobre `TransferFuture`, bulk IN de
4 KB (`GadgetTransferSize`) com timeout de 2 s (`BULK_IN_TIMEOUT`).
`TransferError`, OUT curto ou timeout vira `HandshakeError::Transport`.
`RecordedTransport` grava cada frame tx/rx (`bulk tx|rx revision= length= kind=`).
CLI `bulk` manda um VersionReq (`request_id` 1); `handshake [ip] [port]` roda
`handshake()` com config padrão `127.0.0.1:5000` e imprime o trace.

Live S9+ no `handshake`: SetModeRsp, VersionRsp (`2.17.2.0`) e DeviceScanRsp
respondem; `DeviceAddInd` não vem (é descoberta Wi-Fi do ConnLib) e o CLI para
no timeout desse passo. `ConnectReq` no `ss_conn_service2` só sai quando o
telefone abre TCP no host (`Connsvc_Data_Tcp_OnAccept`).

Attach USB (`src/attach.rs` + `src/device_info.rs`): segue o
`Connsvc_USB_DeviceInitiate` depois do Version: `DeviceInfoReq` →
`DeviceInfoRsp` (rev 9, 0xd8: status @0x14, Suid @0x18, Model @0x58, Daemon
file version @0x98) → `HostAttachedReq` → StatusRsp rev 11. Live S9+: model
`SM-G9650`, daemon `2.17.2.0`, host attached `status=0`.

Config (`src/config.rs` + `src/exchange.rs`): `ExchangeConfigReq` (rev 22,
0x4a: config de 54 bytes = u16 `UsbDeviceOSType` + 13 u32 nomeados pelos logs
`Connsvc_USB_ExchangeConfiguration`) → `ExchangeConfigRsp` (0x4e: status @0x14,
config @0x18) → `ActivateConfigReq` (rev 23, 0x14) → StatusRsp rev 23. Status
diferente de zero vira `HandshakeError::ExchangeFailed` / `ActivateFailed`.
CLI `attach` roda até o Activate. Live S9+: `exchange status=0`, config
`ostype=4 keepalive_ms=3000 usb_buffer=4095 socket_buffer=4095 ...`,
`activate status=0`.

Ainda fora: KeepAlive timer, ConnectionOpen/Data, ExchangeConfigReq iniciado
pelo telefone, KMS/HID, vídeo H.264.

Não instale o PKG oficial nem o kext `ssud` (SIP). HDMI DualMode e DeX virtual
One UI 8 / scrcpy `--new-display` ficam em outros protocolos.

## Testes

```bash
cargo test
cargo fmt --check
```

CI no GitHub Actions: `cargo fmt --check` e `cargo test` em `ubuntu-latest`.

## CLI

```bash
cargo run -- identify 04e8:6860
cargo run -- scan
cargo run -- open
cargo run -- bulk
cargo run -- attach
cargo run -- handshake
```
