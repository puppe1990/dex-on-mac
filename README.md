# dex-on-mac

Cliente DeX-on-PC para macOS, reconstruído a partir do instalador oficial
Samsung DeX for Mac **2.4.0.21** (`SamsungDeXSetupMac.dmg`).

O S9+ (SM-G9650, `04e8:6860`) fala `conn_gadget` + ConnProt. Esta fatia cobre o
header, o filtro USB do instalador e a interface vendor do gadget.

## Slice atual

- Header ConnProt 12 bytes LE: magic `CONN` (`0x4E4E4F43`), revision, size
- Filtro VID/PID copiado de `ConnectSamsungDevice.sh`
- Interface USB `conn_gadget`: classe `0xFF`, subclass `0x40`, protocol `2`
- CLI `identify`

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

Ainda fora: USB scan (`nusb`/`rusb`), túnel DEXONPC/KMS na porta 50912,
vídeo H.264.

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
```
