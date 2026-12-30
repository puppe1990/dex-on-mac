//! DeX-on-PC host stack reconstructed from Samsung DeX for Mac 2.4.0.21.
//!
//! HDMI DualMode and One UI 8 scrcpy virtual-display DeX are different protocols.

pub mod attach;
pub mod bulk_reply;
pub mod bulk_trace;
pub mod codec;
pub mod config;
pub mod conn_gadget;
pub mod connect;
pub mod connection_open;
pub mod data;
pub mod device_add;
pub mod device_attach;
pub mod device_info;
pub mod dexonpc;
pub mod dop_start;
pub mod exchange;
pub mod handshake;
pub mod header;
pub mod indication_demux;
pub mod message;
pub mod samsung_usb;
pub mod usb_bulk;
pub mod usb_frame;
pub mod usb_scan;
pub mod usb_xfer;

pub use attach::{attach, format_attach_report, AttachInfo};
pub use bulk_reply::{
    format_bulk_reply, format_bulk_version_rsp, parse_bulk_version_reply, BulkReplyError,
};
pub use bulk_trace::{format_bulk_frame, RecordedTransport};
pub use codec::{
    encode_id_req, encode_set_mode_req, encode_status_rsp, encode_version_rsp, parse_id_req,
    parse_set_mode_req, parse_status_rsp, parse_version_rsp, IdReq, SetModeReq, StatusRsp,
    VersionRsp, SERVICE_MODE_USB,
};
pub use config::{
    encode_configuration, encode_exchange_config_req, encode_exchange_config_rsp,
    format_configuration, parse_configuration, parse_exchange_config_req,
    parse_exchange_config_rsp, ConnConfiguration, ExchangeConfigReq, ExchangeConfigRsp,
    CONN_CONFIGURATION_LEN, EXCHANGE_CONFIG_REQ_LEN, EXCHANGE_CONFIG_RSP_LEN,
};
pub use conn_gadget::{is_conn_gadget, CONN_GADGET_PROTOCOL, CONN_GADGET_SUBCLASS, VENDOR_CLASS};
pub use connect::{
    connect_connection, encode_connect_req, encode_connect_rsp, format_connect_rsp,
    parse_connect_req, parse_connect_rsp, ConnectReq, ConnectRsp,
};
pub use connection_open::{
    encode_connection_open_req, encode_connection_open_rsp, encode_connection_param,
    format_connection_rsp, open_connection, parse_connection_open_req, parse_connection_open_rsp,
    parse_connection_param, ConnectionOpenReq, ConnectionOpenRsp, ConnectionParam,
    CONNECTION_OPEN_REQ_LEN, CONNECTION_OPEN_RSP_LEN, CONNECTION_PARAM_LEN, CONNECTION_PARAM_MAGIC,
    IP_FAMILY_INET, OPERATION_BIDIRECTIONAL, OPERATION_CONNECT, PROTOCOL_TCP, PROTOCOL_UDP,
};
pub use data::{
    encode_data_req, encode_data_resp, format_data_req, format_data_resp, parse_data_req,
    parse_data_resp, send_data, DataReq, DataResp, DATA_OFFSET, DATA_REQ_HEADER_LEN, DATA_RESP_LEN,
};
pub use device_add::{encode_device_add_ind, parse_device_add_ind, DeviceAddInd};
pub use device_attach::{
    encode_device_attach_ind, is_device_attach_ind, parse_device_attach_ind, DeviceAttachInd,
    DEVICE_ATTACH_IND_LEN,
};
pub use device_info::{
    encode_device_info_rsp, format_device_info_rsp, parse_device_info_rsp, DeviceInfoRsp,
    DEVICE_INFO_RSP_LEN,
};
pub use dexonpc::{
    encode_app_attached_ind, format_hms, is_device_app_start_tag, is_pc_app_start_tag,
    parse_app_attached_ind, pc_app_start_tag, AppAttachedInd, APP_ATTACHED_IND_LEN, APP_TAG_PREFIX,
    DEVICE_APP_START_STRING, PC_APP_START_STRING,
};
pub use dop_start::{
    dop_start_loop, DopStartConfig, DopStartOutcome, DOP_START_INTERVAL, MAX_DOP_START_ATTEMPTS,
};
pub use exchange::{configure, format_configure_report, keep_alive, ConfigureInfo};
pub use handshake::{handshake, ConnTransport, FakeTransport, HandshakeConfig, HandshakeError};
pub use header::{ConnStackHeader, HeaderError, CONN_MAGIC};
pub use indication_demux::DeviceAttachDemux;
pub use message::{encode_version_req, MessageKind, MessageRevision};
pub use samsung_usb::{is_samsung_dex_candidate, parse_vid_pid, SAMSUNG_VID};
pub use usb_bulk::{
    format_open_hit, open_first_gadget, select_gadget_bulk, usb_transfer, BulkError, ClaimedGadget,
    GadgetBulk, UsbEndpointDesc, UsbInterfaceDesc, UsbTransfer,
};
pub use usb_frame::{
    encode_usb_frame, parse_usb_frame, UsbFrameError, UsbGadgetFrame, USB_MIN_MESSAGE_LEN,
};
pub use usb_scan::{
    format_scan_hit, scan, FakeEnumerator, NusbEnumerator, ScanDevice, ScanError, ScanInterface,
    UsbEnumerator,
};
pub use usb_xfer::{FakeBulk, NusbBulkTransport, BULK_IN_TIMEOUT, GADGET_TRANSFER_SIZE};
