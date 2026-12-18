use dex_on_mac::{
    encode_version_req, format_bulk_reply, format_bulk_version_rsp, format_open_hit,
    format_scan_hit, is_samsung_dex_candidate, open_first_gadget, parse_bulk_version_reply,
    parse_usb_frame, parse_vid_pid, scan, BulkError, ClaimedGadget, ConnTransport, HandshakeError,
    NusbBulkTransport, NusbEnumerator,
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
        _ => {
            eprintln!("uso: dex-on-mac identify <vid:pid>");
            eprintln!("     dex-on-mac scan");
            eprintln!("     dex-on-mac open");
            eprintln!("     dex-on-mac bulk");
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
