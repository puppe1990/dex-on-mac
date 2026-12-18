use dex_on_mac::{is_samsung_dex_candidate, parse_vid_pid};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, pair] if cmd == "identify" => identify(pair),
        _ => {
            eprintln!("uso: dex-on-mac identify <vid:pid>");
            eprintln!("exemplo: dex-on-mac identify 04e8:6860");
            std::process::exit(2);
        }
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
