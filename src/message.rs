//! ConnProt message revision and kind.
//!
//! Revisions come from the `__const` pool at 0x3d7a8 in ss_conn_lib2.dylib
//! (CONN + u32 revision) loaded by each `ConnProtBuild*` builder.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRevision {
    SetMode,
    Version,
    Connect,
    Disconnect,
    Data,
    DeviceScan,
    DeviceAddInd,
    DeviceInfo,
    KeepAlive,
    HostAttached,
    AppAttachedInd,
    DeviceAttachInd,
    ConnectionOpen,
    ConnectionClose,
    ExchangeConfig,
    ActivateConfig,
    Unknown(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Request,
    Response,
    Indication,
    Unknown(u32),
}

impl MessageRevision {
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::SetMode,
            2 => Self::Version,
            3 => Self::Connect,
            4 => Self::Disconnect,
            5 => Self::Data,
            6 => Self::DeviceScan,
            7 => Self::DeviceAddInd,
            9 => Self::DeviceInfo,
            10 => Self::KeepAlive,
            11 => Self::HostAttached,
            12 => Self::AppAttachedInd,
            13 => Self::DeviceAttachInd,
            20 => Self::ConnectionOpen,
            21 => Self::ConnectionClose,
            22 => Self::ExchangeConfig,
            23 => Self::ActivateConfig,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::SetMode => 1,
            Self::Version => 2,
            Self::Connect => 3,
            Self::Disconnect => 4,
            Self::Data => 5,
            Self::DeviceScan => 6,
            Self::DeviceAddInd => 7,
            Self::DeviceInfo => 9,
            Self::KeepAlive => 10,
            Self::HostAttached => 11,
            Self::AppAttachedInd => 12,
            Self::DeviceAttachInd => 13,
            Self::ConnectionOpen => 20,
            Self::ConnectionClose => 21,
            Self::ExchangeConfig => 22,
            Self::ActivateConfig => 23,
            Self::Unknown(value) => value,
        }
    }
}

impl MessageKind {
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::Indication,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::Request => 1,
            Self::Response => 2,
            Self::Indication => 3,
            Self::Unknown(value) => value,
        }
    }
}

pub fn encode_version_req(request_id: u32) -> [u8; 20] {
    let header = crate::header::ConnStackHeader::new(MessageRevision::Version, 20)
        .expect("VersionReq size 20 is above the 12-byte header");
    let mut bytes = [0u8; 20];
    bytes[..12].copy_from_slice(&header.encode());
    bytes[12..16].copy_from_slice(&MessageKind::Request.to_u32().to_le_bytes());
    bytes[16..20].copy_from_slice(&request_id.to_le_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{ConnStackHeader, CONN_MAGIC};
    use fake::{Fake, Faker};

    #[test]
    fn version_revision_is_two() {
        assert_eq!(MessageRevision::from_u32(2), MessageRevision::Version);
        assert_eq!(MessageRevision::Version.to_u32(), 2);
    }

    #[test]
    fn set_mode_revision_is_one() {
        assert_eq!(MessageRevision::from_u32(1), MessageRevision::SetMode);
    }

    #[test]
    fn app_attached_ind_revision_is_twelve() {
        assert_eq!(
            MessageRevision::from_u32(12),
            MessageRevision::AppAttachedInd
        );
        assert_eq!(MessageRevision::AppAttachedInd.to_u32(), 12);
    }

    #[test]
    fn device_attach_ind_revision_is_thirteen() {
        assert_eq!(
            MessageRevision::from_u32(13),
            MessageRevision::DeviceAttachInd
        );
        assert_eq!(MessageRevision::DeviceAttachInd.to_u32(), 13);
    }

    #[test]
    fn unknown_revision_keeps_the_wire_value() {
        let value: u32 = (30..4000).fake();
        assert_eq!(
            MessageRevision::from_u32(value),
            MessageRevision::Unknown(value)
        );
    }

    #[test]
    fn request_kind_is_one_response_two_indication_three() {
        assert_eq!(MessageKind::from_u32(1), MessageKind::Request);
        assert_eq!(MessageKind::from_u32(2), MessageKind::Response);
        assert_eq!(MessageKind::from_u32(3), MessageKind::Indication);
        assert_eq!(MessageKind::Request.to_u32(), 1);
    }

    #[test]
    fn version_req_is_twenty_bytes_with_request_kind() {
        let request_id: u32 = Faker.fake();
        let bytes = encode_version_req(request_id);
        let header = ConnStackHeader::parse(&bytes).expect("header");
        assert_eq!(header.revision, MessageRevision::Version);
        assert_eq!(header.size, 20);
        assert_eq!(
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            CONN_MAGIC
        );
        assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            request_id
        );
    }
}
