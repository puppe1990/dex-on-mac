use dex_on_mac::{
    attach, encode_version_req, format_attach_report, format_bulk_reply, format_bulk_version_rsp,
    format_open_hit, format_scan_hit, handshake, is_samsung_dex_candidate, open_first_gadget,
    parse_bulk_version_reply, parse_usb_frame, parse_vid_pid, scan, BulkError, ClaimedGadget,
    ConnTransport, HandshakeConfig, HandshakeError, NusbBulkTransport, NusbEnumerator,
    RecordedTransport, SERVICE_MODE_USB,
};

/// Primeiro `request_id` do fio, igual ao `sendDopStart` (issue 6).
const BULK_VERSION_REQUEST_ID: u32 = 1;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, pair] if cmd == "identify" => identify(pair),
        [cmd] if cmd == "scan" => scan_bus(),
        [cmd] if cmd == "open" => open_bulk(),
        [cmd] if cmd == "bulk" => bulk(),
        [cmd] if cmd == "attach" => attach_cmd(),
        [cmd, rest @ ..] if cmd == "handshake" => handshake_cmd(rest),
        _ => {
            eprintln!("uso: dex-on-mac identify <vid:pid>");
            eprintln!("     dex-on-mac scan");
            eprintln!("     dex-on-mac open");
            eprintln!("     dex-on-mac bulk");
            eprintln!("     dex-on-mac attach");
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

fn handshake_cmd(args: &[String]) {
    let cfg = match handshake_config(args) {
        Ok(cfg) => cfg,
        Err(message) => exit_with(&message),
    };
    let claimed = open_gadget_or_exit();
    let transport = NusbBulkTransport::new(claimed.interface, claimed.bulk);
    let mut traced = RecordedTransport::new(transport);
    let result = handshake(&mut traced, &cfg);
    for line in traced.transcript() {
        println!("{line}");
    }
    match result {
        Ok(()) => println!("handshake ok"),
        Err(err) => exit_with(&err.to_string()),
    }
}

fn attach_cmd() {
    let claimed = open_gadget_or_exit();
    let transport = NusbBulkTransport::new(claimed.interface, claimed.bulk);
    let mut traced = RecordedTransport::new(transport);
    let result = attach(&mut traced);
    for line in traced.transcript() {
        println!("{line}");
    }
    match result {
        Ok(info) => println!("{}", format_attach_report(&info)),
        Err(err) => exit_with(&err.to_string()),
    }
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
    use dex_on_mac::SERVICE_MODE_USB;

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
}
