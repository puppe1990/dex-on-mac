//! USB interface of kernel `f_conn_gadget.c` (class 0xFF / subclass 0x40 / protocol 2).

pub const VENDOR_CLASS: u8 = 0xFF;
pub const CONN_GADGET_SUBCLASS: u8 = 0x40;
pub const CONN_GADGET_PROTOCOL: u8 = 2;

pub fn is_conn_gadget(class: u8, subclass: u8, protocol: u8) -> bool {
    class == VENDOR_CLASS && subclass == CONN_GADGET_SUBCLASS && protocol == CONN_GADGET_PROTOCOL
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake::{Fake, Faker};

    #[test]
    fn matches_vendor_specific_bulk_gadget() {
        assert!(is_conn_gadget(
            VENDOR_CLASS,
            CONN_GADGET_SUBCLASS,
            CONN_GADGET_PROTOCOL
        ));
    }

    #[test]
    fn rejects_adb_or_mtp_interface() {
        let class: u8 = Faker.fake();
        let class = if class == VENDOR_CLASS {
            class ^ 1
        } else {
            class
        };
        assert!(!is_conn_gadget(
            class,
            CONN_GADGET_SUBCLASS,
            CONN_GADGET_PROTOCOL
        ));
        assert!(!is_conn_gadget(VENDOR_CLASS, 0x42, CONN_GADGET_PROTOCOL));
        assert!(!is_conn_gadget(VENDOR_CLASS, CONN_GADGET_SUBCLASS, 1));
    }
}
