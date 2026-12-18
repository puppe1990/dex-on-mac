//! Claim conn_gadget bulk IN/OUT. Endpoints come from descriptors, not hardcoded.
//!
//! `ss_conn_service2` `Connsvc_USB_GetPipe` matches kUSBBulk + direction
//! (`0x10002ef78`); live S9+ gadget is iface 3, OUT 0x03 / IN 0x85.

use crate::conn_gadget::is_conn_gadget;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbTransfer {
    Control,
    Isochronous,
    Bulk,
    Interrupt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbEndpointDesc {
    pub address: u8,
    pub transfer: UsbTransfer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbInterfaceDesc {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub endpoints: Vec<UsbEndpointDesc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GadgetBulk {
    pub interface: u8,
    pub bulk_out: u8,
    pub bulk_in: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkError {
    NoGadgetInterface,
    MissingBulkPair { interface: u8 },
}

impl std::fmt::Display for BulkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoGadgetInterface => {
                write!(f, "USB bulk: nenhuma interface conn_gadget 0xFF/0x40/2")
            }
            Self::MissingBulkPair { interface } => write!(
                f,
                "USB bulk: iface {interface} conn_gadget sem par bulk IN/OUT"
            ),
        }
    }
}

pub fn select_gadget_bulk(ifaces: &[UsbInterfaceDesc]) -> Result<GadgetBulk, BulkError> {
    let gadget = ifaces
        .iter()
        .find(|iface| is_conn_gadget(iface.class, iface.subclass, iface.protocol))
        .ok_or(BulkError::NoGadgetInterface)?;
    let bulk_out = bulk_addr(gadget, false);
    let bulk_in = bulk_addr(gadget, true);
    match (bulk_out, bulk_in) {
        (Some(bulk_out), Some(bulk_in)) => Ok(GadgetBulk {
            interface: gadget.number,
            bulk_out,
            bulk_in,
        }),
        _ => Err(BulkError::MissingBulkPair {
            interface: gadget.number,
        }),
    }
}

pub fn format_open_hit(vid: u16, pid: u16, serial: &str, bulk: &GadgetBulk) -> String {
    format!(
        "{vid:04x}:{pid:04x} serial={serial} iface={} bulk_out={:#04x} bulk_in={:#04x}",
        bulk.interface, bulk.bulk_out, bulk.bulk_in
    )
}

fn bulk_addr(iface: &UsbInterfaceDesc, inbound: bool) -> Option<u8> {
    iface.endpoints.iter().find_map(|ep| {
        let is_in = ep.address & 0x80 != 0;
        (ep.transfer == UsbTransfer::Bulk && is_in == inbound).then_some(ep.address)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn_gadget::{CONN_GADGET_PROTOCOL, CONN_GADGET_SUBCLASS, VENDOR_CLASS};

    fn bulk_ep(address: u8) -> UsbEndpointDesc {
        UsbEndpointDesc {
            address,
            transfer: UsbTransfer::Bulk,
        }
    }

    fn gadget_iface(bulk_out: u8, bulk_in: u8) -> UsbInterfaceDesc {
        UsbInterfaceDesc {
            number: 3,
            class: VENDOR_CLASS,
            subclass: CONN_GADGET_SUBCLASS,
            protocol: CONN_GADGET_PROTOCOL,
            endpoints: vec![bulk_ep(bulk_in), bulk_ep(bulk_out)],
        }
    }

    fn s9_plus_layout(gadget_out: u8, gadget_in: u8) -> Vec<UsbInterfaceDesc> {
        vec![
            UsbInterfaceDesc {
                number: 0,
                class: VENDOR_CLASS,
                subclass: 0xff,
                protocol: 0,
                endpoints: vec![
                    bulk_ep(0x81),
                    bulk_ep(0x01),
                    UsbEndpointDesc {
                        address: 0x82,
                        transfer: UsbTransfer::Interrupt,
                    },
                ],
            },
            UsbInterfaceDesc {
                number: 1,
                class: 2,
                subclass: 2,
                protocol: 1,
                endpoints: vec![UsbEndpointDesc {
                    address: 0x84,
                    transfer: UsbTransfer::Interrupt,
                }],
            },
            UsbInterfaceDesc {
                number: 2,
                class: 10,
                subclass: 0,
                protocol: 0,
                endpoints: vec![bulk_ep(0x83), bulk_ep(0x02)],
            },
            gadget_iface(gadget_out, gadget_in),
            UsbInterfaceDesc {
                number: 4,
                class: VENDOR_CLASS,
                subclass: 0x42,
                protocol: 1,
                endpoints: vec![bulk_ep(0x04), bulk_ep(0x86)],
            },
        ]
    }

    #[test]
    fn s9_plus_conn_gadget_picks_bulk_out_03_and_in_85() {
        let bulk = select_gadget_bulk(&s9_plus_layout(0x03, 0x85)).expect("bulk");
        assert_eq!(
            bulk,
            GadgetBulk {
                interface: 3,
                bulk_out: 0x03,
                bulk_in: 0x85,
            }
        );
    }

    #[test]
    fn select_gadget_bulk_ignores_adb_bulk_pair() {
        let bulk = select_gadget_bulk(&s9_plus_layout(0x03, 0x85)).expect("bulk");
        assert_eq!(bulk.interface, 3);
        assert_ne!(bulk.bulk_out, 0x04);
        assert_ne!(bulk.bulk_in, 0x86);
    }

    #[test]
    fn select_gadget_bulk_uses_fake_gadget_endpoint_addresses() {
        use fake::Fake;
        let bulk_out = 1 + (0..7).fake::<u8>();
        let bulk_in = 0x80 | (1 + (0..7).fake::<u8>());
        let bulk = select_gadget_bulk(&s9_plus_layout(bulk_out, bulk_in)).expect("bulk");
        assert_eq!(bulk.bulk_out, bulk_out);
        assert_eq!(bulk.bulk_in, bulk_in);
        assert_eq!(bulk.interface, 3);
    }

    #[test]
    fn select_gadget_bulk_errors_without_bulk_pair() {
        let mut ifaces = s9_plus_layout(0x03, 0x85);
        ifaces[3].endpoints = vec![UsbEndpointDesc {
            address: 0x87,
            transfer: UsbTransfer::Interrupt,
        }];
        let err = select_gadget_bulk(&ifaces).expect_err("pair");
        assert_eq!(err, BulkError::MissingBulkPair { interface: 3 });
    }

    #[test]
    fn select_gadget_bulk_errors_without_conn_gadget() {
        let adb_only = vec![UsbInterfaceDesc {
            number: 4,
            class: VENDOR_CLASS,
            subclass: 0x42,
            protocol: 1,
            endpoints: vec![bulk_ep(0x04), bulk_ep(0x86)],
        }];
        let err = select_gadget_bulk(&adb_only).expect_err("gadget");
        assert_eq!(err, BulkError::NoGadgetInterface);
    }

    #[test]
    fn format_open_hit_prints_vid_pid_serial_and_bulk_pair() {
        use crate::samsung_usb::SAMSUNG_VID;
        use fake::Fake;
        let serial: String = (0..8)
            .map(|_| (b'a' + (0..26).fake::<u8>()) as char)
            .collect();
        let bulk_out = 1 + (0..7).fake::<u8>();
        let bulk_in = 0x80 | (1 + (0..7).fake::<u8>());
        let line = format_open_hit(
            SAMSUNG_VID,
            0x6860,
            &serial,
            &GadgetBulk {
                interface: 3,
                bulk_out,
                bulk_in,
            },
        );
        assert_eq!(
            line,
            format!(
                "04e8:6860 serial={serial} iface=3 bulk_out={bulk_out:#04x} bulk_in={bulk_in:#04x}"
            )
        );
    }
}
