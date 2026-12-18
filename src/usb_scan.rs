//! USB scan of DeX-on-PC candidates (installer VID/PID + conn_gadget).

use crate::conn_gadget::is_conn_gadget;
use crate::samsung_usb::is_samsung_dex_candidate;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanInterface {
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanDevice {
    pub vid: u16,
    pub pid: u16,
    pub serial: String,
    pub interfaces: Vec<ScanInterface>,
}

pub fn is_dex_scan_hit(dev: &ScanDevice) -> bool {
    is_samsung_dex_candidate(dev.vid, dev.pid)
        && dev
            .interfaces
            .iter()
            .any(|iface| is_conn_gadget(iface.class, iface.subclass, iface.protocol))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn_gadget::{CONN_GADGET_PROTOCOL, CONN_GADGET_SUBCLASS, VENDOR_CLASS};
    use crate::samsung_usb::SAMSUNG_VID;
    use fake::Fake;

    fn gadget_iface() -> ScanInterface {
        ScanInterface {
            class: VENDOR_CLASS,
            subclass: CONN_GADGET_SUBCLASS,
            protocol: CONN_GADGET_PROTOCOL,
        }
    }

    fn fake_serial() -> String {
        (0..8)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect()
    }

    #[test]
    fn s9_plus_conn_gadget_is_a_scan_hit() {
        let dev = ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6860,
            serial: fake_serial(),
            interfaces: vec![gadget_iface()],
        };
        assert!(is_dex_scan_hit(&dev));
    }
}
