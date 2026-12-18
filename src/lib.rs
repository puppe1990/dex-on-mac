//! DeX-on-PC host stack reconstructed from Samsung DeX for Mac 2.4.0.21.
//!
//! HDMI DualMode and One UI 8 scrcpy virtual-display DeX are different protocols.

pub mod header;
pub mod message;

pub use header::{ConnStackHeader, HeaderError, CONN_MAGIC};
pub use message::{MessageKind, MessageRevision};
