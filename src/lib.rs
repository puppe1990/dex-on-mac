//! DeX-on-PC host stack reconstructed from Samsung DeX for Mac 2.4.0.21.
//!
//! HDMI DualMode and One UI 8 scrcpy virtual-display DeX are different protocols.

pub mod codec;
pub mod conn_gadget;
pub mod header;
pub mod message;
pub mod samsung_usb;

pub use conn_gadget::{is_conn_gadget, CONN_GADGET_PROTOCOL, CONN_GADGET_SUBCLASS, VENDOR_CLASS};
pub use header::{ConnStackHeader, HeaderError, CONN_MAGIC};
pub use message::{MessageKind, MessageRevision};
pub use samsung_usb::{is_samsung_dex_candidate, parse_vid_pid, SAMSUNG_VID};
