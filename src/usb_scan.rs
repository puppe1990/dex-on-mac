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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    Enumerator { detail: String },
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Enumerator { detail } => write!(f, "USB scan enumerator: {detail}"),
        }
    }
}

pub trait UsbEnumerator {
    fn list(&self) -> Result<Vec<ScanDevice>, ScanError>;
}

pub struct FakeEnumerator {
    devices: Vec<ScanDevice>,
}

impl FakeEnumerator {
    pub fn new(devices: impl IntoIterator<Item = ScanDevice>) -> Self {
        Self {
            devices: devices.into_iter().collect(),
        }
    }
}

impl UsbEnumerator for FakeEnumerator {
    fn list(&self) -> Result<Vec<ScanDevice>, ScanError> {
        Ok(self.devices.clone())
    }
}

pub fn scan<E: UsbEnumerator>(enumerator: &E) -> Result<Vec<ScanDevice>, ScanError> {
    Ok(enumerator
        .list()?
        .into_iter()
        .filter(is_dex_scan_hit)
        .collect())
}

pub struct NusbEnumerator;

fn scan_device_from_nusb(info: nusb::DeviceInfo) -> ScanDevice {
    ScanDevice {
        vid: info.vendor_id(),
        pid: info.product_id(),
        serial: info.serial_number().unwrap_or("").to_string(),
        interfaces: info
            .interfaces()
            .map(|iface| ScanInterface {
                class: iface.class(),
                subclass: iface.subclass(),
                protocol: iface.protocol(),
            })
            .collect(),
    }
}

impl UsbEnumerator for NusbEnumerator {
    fn list(&self) -> Result<Vec<ScanDevice>, ScanError> {
        let devices = nusb::list_devices().map_err(|err| ScanError::Enumerator {
            detail: err.to_string(),
        })?;
        Ok(devices.map(scan_device_from_nusb).collect())
    }
}

pub fn format_scan_hit(dev: &ScanDevice) -> String {
    format!("{:04x}:{:04x} serial={}", dev.vid, dev.pid, dev.serial)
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

    #[test]
    fn fake_enumerator_scan_lists_s9_gadget() {
        let gadget = ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6860,
            serial: fake_serial(),
            interfaces: vec![gadget_iface()],
        };
        let hits = scan(&FakeEnumerator::new([gadget.clone()])).expect("scan");
        assert_eq!(hits, vec![gadget]);
    }

    fn adb_iface() -> ScanInterface {
        ScanInterface {
            class: VENDOR_CLASS,
            subclass: 0x42,
            protocol: 1,
        }
    }

    #[test]
    fn fake_enumerator_scan_ignores_wireless_exception_6872() {
        let gadget = ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6860,
            serial: fake_serial(),
            interfaces: vec![gadget_iface()],
        };
        let rejected = ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6872,
            serial: fake_serial(),
            interfaces: vec![gadget_iface()],
        };
        let hits = scan(&FakeEnumerator::new([gadget.clone(), rejected])).expect("scan");
        assert_eq!(hits, vec![gadget]);
    }

    #[test]
    fn fake_enumerator_scan_ignores_adb_only() {
        let gadget = ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6860,
            serial: fake_serial(),
            interfaces: vec![gadget_iface()],
        };
        let adb = ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6860,
            serial: fake_serial(),
            interfaces: vec![adb_iface()],
        };
        let hits = scan(&FakeEnumerator::new([gadget.clone(), adb])).expect("scan");
        assert_eq!(hits, vec![gadget]);
    }

    #[test]
    fn nusb_enumerator_lists_without_talking_to_a_phone() {
        let hits = scan(&NusbEnumerator);
        assert!(hits.is_ok(), "{hits:?}");
    }

    #[test]
    fn format_scan_hit_prints_vid_pid_and_serial() {
        let serial = fake_serial();
        let line = format_scan_hit(&ScanDevice {
            vid: SAMSUNG_VID,
            pid: 0x6860,
            serial: serial.clone(),
            interfaces: vec![gadget_iface()],
        });
        assert_eq!(line, format!("04e8:6860 serial={serial}"));
    }
}
