use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dex_on_mac::{
    attach, configure, connect_connection, dop_start_loop, encode_version_req,
    format_attach_report, format_bulk_reply, format_bulk_version_rsp, format_configure_report,
    format_connect_rsp, format_connection_rsp, format_data_resp, format_hms, format_open_hit,
    format_scan_hit, handshake, is_samsung_dex_candidate, keep_alive, open_connection,
    open_first_gadget, parse_bulk_version_reply, parse_usb_frame, parse_vid_pid, scan, send_data,
    AttachInfo, BulkError, ClaimedGadget, ConfigureInfo, ConnConfiguration, ConnTransport,
    ConnectRsp, ConnectionOpenRsp, ConnectionParam, DataReq, DataResp, DeviceAttachDemux,
    DopStartConfig, DopStartOutcome, HandshakeConfig, HandshakeError, NusbBulkTransport,
    NusbEnumerator, RecordedTransport, IP_FAMILY_INET, PROTOCOL_TCP, PROTOCOL_UDP,
    SERVICE_MODE_USB,
};

/// Primeiro `request_id` do fio, igual ao `sendDopStart` (issue 6).
const BULK_VERSION_REQUEST_ID: u32 = 1;
const DEFAULT_CFG_ID: u32 = 1;
const CONNECT_REQUEST_ID: u32 = 8;
const DATA_REQUEST_ID: u32 = 9;
/// Id local da conexão: `Connsvc_Data_Tcp_ConnectionNew` começa o contador em 1000.
const LOCAL_CONNECTION_ID: u32 = 1000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, pair] if cmd == "identify" => identify(pair),
        [cmd] if cmd == "scan" => scan_bus(),
        [cmd] if cmd == "open" => open_bulk(),
        [cmd] if cmd == "bulk" => bulk(),
        [cmd] if cmd == "attach" => attach_cmd(),
        [cmd, rest @ ..] if cmd == "connection" => connection_cmd(rest),
        [cmd, rest @ ..] if cmd == "data" => data_cmd(rest),
        [cmd, rest @ ..] if cmd == "dop-start" => dop_start_cmd(rest),
        [cmd, rest @ ..] if cmd == "handshake" => handshake_cmd(rest),
        _ => {
            eprintln!("uso: dex-on-mac identify <vid:pid>");
            eprintln!("     dex-on-mac scan");
            eprintln!("     dex-on-mac open");
            eprintln!("     dex-on-mac bulk");
            eprintln!("     dex-on-mac attach");
            eprintln!("     dex-on-mac connection <tcp|udp> <port> [client_port]");
            eprintln!("     dex-on-mac data <tcp|udp> <port> <texto>");
            eprintln!("     dex-on-mac dop-start [HH:MM:SS]");
            eprintln!("     dex-on-mac handshake [ip] [port]");
            eprintln!("exemplo: dex-on-mac identify 04e8:6860");
            std::process::exit(2);
        }
    }
}

fn open_bulk() {
    let claimed = open_gadget_or_exit();
    println!(
        "{}",
        format_open_hit(
            claimed.device.vid,
            claimed.device.pid,
            &claimed.device.serial,
            &claimed.bulk
        )
    );
}

fn bulk() {
    let claimed = open_gadget_or_exit();
    let mut transport = NusbBulkTransport::new(claimed.interface, claimed.bulk);
    let reply = match send_version_req(&mut transport) {
        Ok(reply) => reply,
        Err(err) => exit_with(&err.to_string()),
    };
    print_bulk_reply(&reply);
}

fn send_version_req(transport: &mut NusbBulkTransport) -> Result<Vec<u8>, HandshakeError> {
    transport.send(&encode_version_req(BULK_VERSION_REQUEST_ID))?;
    transport.recv()
}

type TracedTransport = DeviceAttachDemux<RecordedTransport<NusbBulkTransport>>;

fn traced_transport(claimed: ClaimedGadget) -> TracedTransport {
    let transport = NusbBulkTransport::new(claimed.interface, claimed.bulk);
    DeviceAttachDemux::new(RecordedTransport::new(transport))
}

fn handshake_cmd(args: &[String]) {
    let cfg = match handshake_config(args) {
        Ok(cfg) => cfg,
        Err(message) => exit_with(&message),
    };
    let mut traced = traced_transport(open_gadget_or_exit());
    let result = handshake(&mut traced, &cfg);
    for line in traced.inner().transcript() {
        println!("{line}");
    }
    match result {
        Ok(()) => println!("handshake ok"),
        Err(err) => exit_with(&err.to_string()),
    }
}

fn attach_cmd() {
    let mut traced = traced_transport(open_gadget_or_exit());
    let result = device_initiate(&mut traced);
    for line in traced.inner().transcript() {
        println!("{line}");
    }
    match result {
        Ok((attach_info, configure_info, keepalive_status)) => {
            println!("{}", format_attach_report(&attach_info));
            println!("{}", format_configure_report(&configure_info));
            println!("keepalive status={keepalive_status}");
        }
        Err(err) => exit_with(&err.to_string()),
    }
}

fn device_initiate<T: ConnTransport>(
    transport: &mut T,
) -> Result<(AttachInfo, ConfigureInfo, u32), HandshakeError> {
    let attach_info = attach(transport)?;
    let configure_info = configure(transport, &ConnConfiguration::usb_default())?;
    let keepalive_status = keep_alive(transport)?;
    Ok((attach_info, configure_info, keepalive_status))
}

fn connection_cmd(args: &[String]) {
    let (protocol, port, client_port) = match connection_args(args) {
        Ok(parsed) => parsed,
        Err(message) => exit_with(&message),
    };
    let mut traced = traced_transport(open_gadget_or_exit());
    let result = run_connection(&mut traced, protocol, port, client_port);
    for line in traced.inner().transcript() {
        println!("{line}");
    }
    match result {
        Ok(rsp) => println!("{}", format_connection_rsp(&rsp)),
        Err(err) => exit_with(&err.to_string()),
    }
}

fn connection_args(args: &[String]) -> Result<(u32, u32, Option<u32>), String> {
    let usage = "uso: dex-on-mac connection <tcp|udp> <port> [client_port]";
    let (proto, port, client_port) = match args {
        [proto, port] => (proto.as_str(), parse_port(port)?, None),
        [proto, port, client_port] => (
            proto.as_str(),
            parse_port(port)?,
            Some(parse_port(client_port)?),
        ),
        _ => return Err(usage.into()),
    };
    Ok((parse_protocol(proto)?, port, client_port))
}

fn parse_protocol(raw: &str) -> Result<u32, String> {
    match raw {
        "tcp" => Ok(PROTOCOL_TCP),
        "udp" => Ok(PROTOCOL_UDP),
        other => Err(format!("protocolo inválido {other:?}: esperado tcp ou udp")),
    }
}

fn run_connection<T: ConnTransport>(
    transport: &mut T,
    protocol: u32,
    port: u32,
    client_port: Option<u32>,
) -> Result<ConnectionOpenRsp, HandshakeError> {
    let (attach_info, _, _) = device_initiate(transport)?;
    let param = match client_port {
        Some(client_port) => ConnectionParam::bidirectional(protocol, port, client_port),
        None => ConnectionParam::connect(protocol, port),
    };
    open_connection(
        transport,
        DEFAULT_CFG_ID,
        &attach_info.device_info.suid,
        param,
    )
}

fn data_cmd(args: &[String]) {
    let (protocol, port, payload) = match data_args(args) {
        Ok(parsed) => parsed,
        Err(message) => exit_with(&message),
    };
    let mut traced = traced_transport(open_gadget_or_exit());
    let result = run_data(&mut traced, protocol, port, payload);
    for line in traced.inner().transcript() {
        println!("{line}");
    }
    match result {
        Ok(reply) => {
            println!("{}", format_connect_rsp(&reply.connect));
            println!("{}", format_data_resp(&reply.data));
        }
        Err(err) => exit_with(&err.to_string()),
    }
}

#[derive(Debug)]
struct DataReply {
    connect: ConnectRsp,
    data: DataResp,
}

fn data_args(args: &[String]) -> Result<(u32, u32, String), String> {
    let usage = "uso: dex-on-mac data <tcp|udp> <port> <texto>";
    let [proto, port, text] = args else {
        return Err(usage.into());
    };
    Ok((parse_protocol(proto)?, parse_port(port)?, text.clone()))
}

fn run_data<T: ConnTransport>(
    transport: &mut T,
    protocol: u32,
    port: u32,
    payload: String,
) -> Result<DataReply, HandshakeError> {
    let (attach_info, _, _) = device_initiate(transport)?;
    let param = ConnectionParam::connect(protocol, port);
    let open = open_connection(
        transport,
        DEFAULT_CFG_ID,
        &attach_info.device_info.suid,
        param,
    )?;
    let connect = connect_connection(
        transport,
        open.cfg_id,
        CONNECT_REQUEST_ID,
        LOCAL_CONNECTION_ID,
    )?;
    let req = DataReq {
        request_id: DATA_REQUEST_ID,
        protocol,
        cfg_id: open.cfg_id,
        ip_family: IP_FAMILY_INET,
        sport: LOCAL_CONNECTION_ID,
        dport: connect.port,
        rqport: port,
        rsport: 0,
        payload: payload.into_bytes(),
    };
    let data = send_data(transport, &req)?;
    Ok(DataReply { connect, data })
}

fn dop_start_cmd(args: &[String]) {
    let fixed_hms = match dop_start_hms(args) {
        Ok(hms) => hms,
        Err(message) => exit_with(&message),
    };
    let mut traced = traced_transport(open_gadget_or_exit());
    let cfg = DopStartConfig::default();
    let result = run_dop_start(&mut traced, &cfg, fixed_hms, std::thread::sleep);
    for line in traced.inner().transcript() {
        println!("{line}");
    }
    match result {
        Ok(outcome) => println!("{}", format_dop_start_outcome(&outcome)),
        Err(err) => exit_with(&err.to_string()),
    }
}

fn dop_start_hms(args: &[String]) -> Result<Option<String>, String> {
    match args {
        [] => Ok(None),
        [hms] => parse_hms(hms).map(Some),
        _ => Err("uso: dex-on-mac dop-start [HH:MM:SS]".into()),
    }
}

fn parse_hms(raw: &str) -> Result<String, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 {
        return Err(invalid_hms(raw));
    }
    let hour = parse_hms_field(parts[0], 23).ok_or_else(|| invalid_hms(raw))?;
    let minute = parse_hms_field(parts[1], 59).ok_or_else(|| invalid_hms(raw))?;
    let second = parse_hms_field(parts[2], 59).ok_or_else(|| invalid_hms(raw))?;
    Ok(format!("{hour:02}:{minute:02}:{second:02}"))
}

fn parse_hms_field(raw: &str, max: u32) -> Option<u32> {
    if raw.len() != 2 || !raw.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let value: u32 = raw.parse().ok()?;
    (value <= max).then_some(value)
}

fn invalid_hms(raw: &str) -> String {
    format!("hora inválida {raw:?}: esperado HH:MM:SS")
}

fn current_utc_hms() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    format_hms(seconds % 86_400)
}

fn run_dop_start<T: ConnTransport, S: FnMut(Duration)>(
    transport: &mut T,
    cfg: &DopStartConfig,
    fixed_hms: Option<String>,
    sleep: S,
) -> Result<DopStartOutcome, HandshakeError> {
    device_initiate(transport)?;
    let now_hms = move || fixed_hms.clone().unwrap_or_else(current_utc_hms);
    dop_start_loop(transport, cfg, now_hms, sleep)
}

fn format_dop_start_outcome(outcome: &DopStartOutcome) -> String {
    format!(
        "dop start device_app_started={} attempts={} tag={}",
        outcome.device_app_started,
        outcome.attempts,
        outcome.device_tag.as_deref().unwrap_or("")
    )
}

fn handshake_config(args: &[String]) -> Result<HandshakeConfig, String> {
    if args.len() > 2 {
        return Err(format!(
            "handshake aceita [ip] [port], recebeu {} args",
            args.len()
        ));
    }
    let ip = args.first().cloned().unwrap_or_else(|| "127.0.0.1".into());
    let port = match args.get(1) {
        Some(raw) => parse_port(raw)?,
        None => 5000,
    };
    Ok(handshake_config_values(ip, port))
}

fn parse_port(raw: &str) -> Result<u32, String> {
    let port: u32 = raw
        .parse()
        .map_err(|_| format!("porta inválida {raw:?}: esperado u32 0..=65535"))?;
    if port > 65535 {
        return Err(format!("porta inválida {port}: esperado u32 0..=65535"));
    }
    Ok(port)
}

fn handshake_config_values(ip: String, port: u32) -> HandshakeConfig {
    HandshakeConfig {
        service_mode: SERVICE_MODE_USB,
        set_mode_id: 1,
        version_id: 2,
        device_scan_id: 3,
        connect_id: 4,
        keep_alive_id: 5,
        cfg_id: 1,
        ip,
        port,
    }
}

fn print_bulk_reply(reply: &[u8]) {
    let frame = match parse_usb_frame(reply) {
        Ok(frame) => frame,
        Err(err) => exit_with(&err.to_string()),
    };
    println!("{}", format_bulk_reply(&frame));
    match parse_bulk_version_reply(reply) {
        Ok(rsp) => println!("{}", format_bulk_version_rsp(&rsp)),
        Err(err) => exit_with(&err.to_string()),
    }
}

fn open_gadget_or_exit() -> ClaimedGadget {
    match open_first_gadget() {
        Ok(claimed) => claimed,
        Err(err) => {
            let code = open_exit(&err);
            eprintln!("{err}");
            std::process::exit(code);
        }
    }
}

fn open_exit(err: &BulkError) -> i32 {
    match err {
        BulkError::NoDevice => 1,
        _ => 2,
    }
}

fn exit_with(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(2);
}

fn scan_bus() {
    let hits = scan(&NusbEnumerator).unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(2);
    });
    if hits.is_empty() {
        eprintln!("nenhum conn_gadget DeX-on-PC no USB");
        std::process::exit(1);
    }
    for hit in hits {
        println!("{}", format_scan_hit(&hit));
    }
}

fn identify(pair: &str) {
    let (vid, pid) = parse_vid_pid(pair).unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(2);
    });
    if is_samsung_dex_candidate(vid, pid) {
        println!("04e8:{pid:04x} entra no filtro DeX-on-PC do instalador Mac");
    } else {
        println!("{vid:04x}:{pid:04x} fica fora do filtro Samsung DeX-on-PC");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dex_on_mac::{
        encode_app_attached_ind, encode_connect_rsp, encode_connection_open_rsp, encode_data_resp,
        encode_device_info_rsp, encode_exchange_config_rsp, encode_status_rsp, encode_version_rsp,
        parse_app_attached_ind, parse_connect_req, parse_connection_open_req, parse_data_req,
        parse_id_req, AppAttachedInd, ConnectReq, ConnectRsp, ConnectionOpenRsp, DataResp,
        DeviceInfoRsp, ExchangeConfigRsp, FakeBulk, MessageRevision, StatusRsp, VersionRsp,
        DEVICE_APP_START_STRING,
    };

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn handshake_config_defaults_to_loopback_and_port_5000() {
        let cfg = handshake_config(&argv(&[])).expect("default");
        assert_eq!(cfg.service_mode, SERVICE_MODE_USB);
        assert_eq!(cfg.ip, "127.0.0.1");
        assert_eq!(cfg.port, 5000);
        assert_eq!(cfg.set_mode_id, 1);
        assert_eq!(cfg.version_id, 2);
        assert_eq!(cfg.device_scan_id, 3);
        assert_eq!(cfg.connect_id, 4);
        assert_eq!(cfg.keep_alive_id, 5);
        assert_eq!(cfg.cfg_id, 1);
    }

    #[test]
    fn handshake_config_takes_ip_and_port_args() {
        let cfg = handshake_config(&argv(&["192.168.15.6", "50912"])).expect("args");
        assert_eq!(cfg.ip, "192.168.15.6");
        assert_eq!(cfg.port, 50912);
    }

    #[test]
    fn handshake_config_rejects_non_numeric_port() {
        let err = handshake_config(&argv(&["127.0.0.1", "abc"])).expect_err("port");
        assert_eq!(err, "porta inválida \"abc\": esperado u32 0..=65535");
    }

    #[test]
    fn handshake_config_rejects_port_above_65535() {
        let err = handshake_config(&argv(&["127.0.0.1", "70000"])).expect_err("port");
        assert_eq!(err, "porta inválida 70000: esperado u32 0..=65535");
    }

    #[test]
    fn handshake_config_rejects_extra_args() {
        let err = handshake_config(&argv(&["127.0.0.1", "5000", "x"])).expect_err("extra");
        assert_eq!(err, "handshake aceita [ip] [port], recebeu 3 args");
    }

    fn device_info_fixture() -> DeviceInfoRsp {
        DeviceInfoRsp {
            request_id: 2,
            status: 0,
            suid: "suid".into(),
            model: "SM-G9650".into(),
            daemon_file_version: "2.17.2.0".into(),
        }
    }

    fn initiate_replies() -> Vec<Vec<u8>> {
        let version = VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 0,
            version: "2.17.2.0".into(),
        };
        let config = ConnConfiguration::usb_default();
        vec![
            encode_version_rsp(&version).to_vec(),
            encode_device_info_rsp(&device_info_fixture()).to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::HostAttached,
                request_id: 3,
                status: 0,
            })
            .to_vec(),
            encode_exchange_config_rsp(&ExchangeConfigRsp {
                request_id: 4,
                status: 0,
                config,
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::ActivateConfig,
                request_id: 5,
                status: 0,
            })
            .to_vec(),
            encode_status_rsp(StatusRsp {
                revision: MessageRevision::KeepAlive,
                request_id: 6,
                status: 0,
            })
            .to_vec(),
        ]
    }

    #[test]
    fn device_initiate_runs_attach_then_exchange_and_activate() {
        let mut bulk = FakeBulk::new(initiate_replies());

        let (attach_info, configure_info, keepalive_status) =
            device_initiate(&mut bulk).expect("device initiate");

        assert_eq!(attach_info.device_info, device_info_fixture());
        assert_eq!(configure_info.exchange_status, 0);
        assert_eq!(
            configure_info.configuration,
            ConnConfiguration::usb_default()
        );
        assert_eq!(configure_info.activate_status, 0);
        assert_eq!(keepalive_status, 0);
        assert_eq!(bulk.sent().len(), 6);
    }

    #[test]
    fn connection_args_parses_tcp_and_udp_with_optional_client_port() {
        assert_eq!(
            connection_args(&argv(&["tcp", "5000"])).expect("tcp"),
            (PROTOCOL_TCP, 5000, None)
        );
        assert_eq!(
            connection_args(&argv(&["udp", "7000", "7001"])).expect("udp"),
            (PROTOCOL_UDP, 7000, Some(7001))
        );
    }

    #[test]
    fn connection_args_rejects_unknown_protocol() {
        let err = connection_args(&argv(&["sctp", "5000"])).expect_err("proto");
        assert_eq!(err, "protocolo inválido \"sctp\": esperado tcp ou udp");
    }

    #[test]
    fn connection_args_rejects_wrong_arity() {
        let err = connection_args(&argv(&["tcp"])).expect_err("arity");
        assert_eq!(
            err,
            "uso: dex-on-mac connection <tcp|udp> <port> [client_port]"
        );
    }

    #[test]
    fn run_connection_runs_initiate_then_sends_connection_open() {
        let mut replies = initiate_replies();
        let rsp = ConnectionOpenRsp {
            request_id: 7,
            status: 0,
            cfg_id: 1,
            response_port: 5100,
            response_client_port: 5101,
        };
        replies.push(encode_connection_open_rsp(&rsp).to_vec());
        let mut bulk = FakeBulk::new(replies);

        let got = run_connection(&mut bulk, PROTOCOL_UDP, 7000, Some(7001)).expect("connection");

        assert_eq!(got, rsp);
        assert_eq!(bulk.sent().len(), 7);
        let sent = parse_connection_open_req(&bulk.sent()[6]).expect("req");
        assert_eq!(sent.cfg_id, 1);
        assert_eq!(sent.suid, "suid");
        assert_eq!(
            sent.param,
            ConnectionParam::bidirectional(PROTOCOL_UDP, 7000, 7001)
        );
    }

    #[test]
    fn data_args_parses_protocol_port_and_payload() {
        let got = data_args(&argv(&["tcp", "5000", "hi"])).expect("data args");
        assert_eq!(got, (PROTOCOL_TCP, 5000, "hi".into()));
    }

    #[test]
    fn data_args_rejects_wrong_arity() {
        let err = data_args(&argv(&["tcp", "5000"])).expect_err("arity");
        assert_eq!(err, "uso: dex-on-mac data <tcp|udp> <port> <texto>");
    }

    fn connect_rsp_fixture() -> ConnectRsp {
        ConnectRsp {
            request_id: CONNECT_REQUEST_ID,
            status: 0,
            result: 0,
            cfg_id: 1,
            ip: "127.0.0.1".into(),
            port: 1003,
        }
    }

    fn data_replies(connect_rsp: &ConnectRsp) -> Vec<Vec<u8>> {
        let mut replies = initiate_replies();
        replies.push(
            encode_connection_open_rsp(&ConnectionOpenRsp {
                request_id: 7,
                status: 0,
                cfg_id: 1,
                response_port: 0,
                response_client_port: 0,
            })
            .to_vec(),
        );
        replies.push(encode_connect_rsp(connect_rsp).to_vec());
        replies.push(
            encode_data_resp(&DataResp {
                request_id: DATA_REQUEST_ID,
                status: 0,
                message_length: 0x38 + 5,
                network_error: 0,
            })
            .to_vec(),
        );
        replies
    }

    #[test]
    fn run_data_runs_initiate_connection_connect_then_sends_data_req() {
        let connect_rsp = connect_rsp_fixture();
        let mut bulk = FakeBulk::new(data_replies(&connect_rsp));

        let got = run_data(&mut bulk, PROTOCOL_TCP, 5000, "hello".into()).expect("data");

        assert_eq!(got.connect, connect_rsp);
        assert_eq!(got.data.status, 0);
        assert_eq!(got.data.message_length, 0x3d);
        assert_eq!(bulk.sent().len(), 9);
        let connect_req = parse_connect_req(&bulk.sent()[7]).expect("connect req");
        assert_eq!(
            connect_req,
            ConnectReq {
                request_id: CONNECT_REQUEST_ID,
                cfg_id: 1,
                ip: String::new(),
                port: LOCAL_CONNECTION_ID,
            }
        );
        let data_req = parse_data_req(&bulk.sent()[8]).expect("data req");
        assert_eq!(
            data_req,
            DataReq {
                request_id: DATA_REQUEST_ID,
                protocol: PROTOCOL_TCP,
                cfg_id: 1,
                ip_family: IP_FAMILY_INET,
                sport: LOCAL_CONNECTION_ID,
                dport: connect_rsp.port,
                rqport: 5000,
                rsport: 0,
                payload: b"hello".to_vec(),
            }
        );
    }

    #[test]
    fn run_data_aborts_when_connect_rsp_has_error() {
        let connect_rsp = ConnectRsp {
            status: 4,
            result: 111,
            ..connect_rsp_fixture()
        };
        let mut bulk = FakeBulk::new(data_replies(&connect_rsp));

        let err = run_data(&mut bulk, PROTOCOL_TCP, 5000, "hello".into()).expect_err("connect");

        assert_eq!(err, HandshakeError::ConnectFailed { status: 4 });
        assert_eq!(bulk.sent().len(), 8);
    }

    #[test]
    fn dop_start_hms_defaults_absent_and_accepts_hh_mm_ss() {
        assert_eq!(dop_start_hms(&argv(&[])).expect("none"), None);
        assert_eq!(
            dop_start_hms(&argv(&["09:08:07"])).expect("hms"),
            Some("09:08:07".into())
        );
    }

    #[test]
    fn dop_start_hms_rejects_invalid_clock_and_extra_args() {
        for bad in ["24:00:00", "12:60:00", "12:00:60", "1:00:00", "aa:bb:cc"] {
            let err = dop_start_hms(&argv(&[bad])).expect_err("clock");
            assert_eq!(err, format!("hora inválida {bad:?}: esperado HH:MM:SS"));
        }
        let err = dop_start_hms(&argv(&["12:00:00", "x"])).expect_err("arity");
        assert_eq!(err, "uso: dex-on-mac dop-start [HH:MM:SS]");
    }

    fn version_rsp_reply() -> Vec<u8> {
        encode_version_rsp(&VersionRsp {
            request_id: 1,
            status: 0,
            major: 2,
            minor: 0,
            version: "2.17.2.0".into(),
        })
        .to_vec()
    }

    fn dop_cfg(max_attempts: u32) -> DopStartConfig {
        DopStartConfig {
            max_attempts,
            interval: Duration::from_millis(1),
        }
    }

    #[test]
    fn run_dop_start_sends_pc_tag_after_initiate() {
        let mut replies = initiate_replies();
        replies.push(version_rsp_reply());
        let mut bulk = FakeBulk::new(replies);

        let outcome = run_dop_start(&mut bulk, &dop_cfg(1), Some("12:34:56".into()), |_| {
            panic!("no sleep on single attempt")
        })
        .expect("dop start");

        assert_eq!(outcome.attempts, 1);
        assert!(!outcome.device_app_started);
        assert_eq!(bulk.sent().len(), 8);
        let version = parse_id_req(&bulk.sent()[6], MessageRevision::Version).expect("version");
        assert_eq!(version.request_id, 1);
        let tag = parse_app_attached_ind(&bulk.sent()[7])
            .expect("tag")
            .app_tag;
        assert_eq!(tag, "dop pc app start | 12:34:56");
    }

    #[test]
    fn run_dop_start_stops_on_device_app_attached_ind() {
        let padded = format!("{DEVICE_APP_START_STRING:<256}");
        let ind = encode_app_attached_ind(&AppAttachedInd { app_tag: padded }).to_vec();
        let mut replies = initiate_replies();
        replies.push(ind);
        let mut bulk = FakeBulk::new(replies);

        let outcome = run_dop_start(&mut bulk, &dop_cfg(5), Some("12:34:56".into()), |_| {
            panic!("device start arrives before sleep")
        })
        .expect("dop start");

        assert_eq!(outcome.attempts, 1);
        assert!(outcome.device_app_started);
        assert_eq!(outcome.device_tag.as_deref(), Some(DEVICE_APP_START_STRING));
        assert_eq!(bulk.sent().len(), 7);
    }
}
