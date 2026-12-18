use dex_on_mac::{
    format_open_hit, format_scan_hit, is_samsung_dex_candidate, open_first_gadget, parse_vid_pid,
    scan, BulkError, NusbEnumerator,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, pair] if cmd == "identify" => identify(pair),
        [cmd] if cmd == "scan" => scan_bus(),
        [cmd] if cmd == "open" => open_bulk(),
        _ => {
            eprintln!("uso: dex-on-mac identify <vid:pid>");
            eprintln!("     dex-on-mac scan");
            eprintln!("     dex-on-mac open");
            eprintln!("exemplo: dex-on-mac identify 04e8:6860");
            std::process::exit(2);
        }
    }
}

fn open_bulk() {
    let claimed = match open_first_gadget() {
        Ok(claimed) => claimed,
        Err(err) => {
            let code = open_exit(&err);
            eprintln!("{err}");
            std::process::exit(code);
        }
    };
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

fn open_exit(err: &BulkError) -> i32 {
    match err {
        BulkError::NoDevice => 1,
        _ => 2,
    }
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
