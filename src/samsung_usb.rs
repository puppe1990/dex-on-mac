//! Samsung USB VID/PID filter from `ConnectSamsungDevice.sh` in the Mac installer.
//!
//! S9+ composite gadget `04e8:6860` sits in the wireless PID window 0x6800..=0x68ff.

pub const SAMSUNG_VID: u16 = 0x04E8;
const HANDPHONE: std::ops::RangeInclusive<u16> = 0x6600..=0x67FF;
const WIRELESS: std::ops::RangeInclusive<u16> = 0x6800..=0x68FF;
const WIRELESS_EXCEPT: u16 = 0x6872;
const CHINA_HSP: u16 = 0x7080;
const S8000: std::ops::RangeInclusive<u16> = 0x4000..=0x4FFF;
const UNSPECIFIED: u16 = 0x6410;
const MTP_B5310: u16 = 0xE20C;
const UMS_B5310: u16 = 0xE201;

pub fn parse_vid_pid(pair: &str) -> Result<(u16, u16), String> {
    let (vid, pid) = pair
        .split_once(':')
        .ok_or_else(|| format!("par USB {pair:?} fora do formato vid:pid (esperado 04e8:6860)"))?;
    let vid = u16::from_str_radix(vid.trim_start_matches("0x"), 16)
        .map_err(|_| format!("VID {vid:?} não é hex u16"))?;
    let pid = u16::from_str_radix(pid.trim_start_matches("0x"), 16)
        .map_err(|_| format!("PID {pid:?} não é hex u16"))?;
    Ok((vid, pid))
}

pub fn is_samsung_dex_candidate(vid: u16, pid: u16) -> bool {
    if vid != SAMSUNG_VID {
        return false;
    }
    HANDPHONE.contains(&pid)
        || (WIRELESS.contains(&pid) && pid != WIRELESS_EXCEPT)
        || pid == CHINA_HSP
        || S8000.contains(&pid)
        || pid == UNSPECIFIED
        || pid == MTP_B5310
        || pid == UMS_B5310
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake::{Fake, Faker};

    #[test]
    fn s9_plus_composite_6860_is_a_candidate() {
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, 0x6860));
    }

    #[test]
    fn wireless_exception_6872_is_rejected() {
        assert!(!is_samsung_dex_candidate(SAMSUNG_VID, WIRELESS_EXCEPT));
    }

    #[test]
    fn handphone_window_is_accepted() {
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, 0x6600));
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, 0x67FF));
    }

    #[test]
    fn other_vendor_is_rejected() {
        let vid: u16 = Faker.fake();
        let vid = if vid == SAMSUNG_VID { vid ^ 1 } else { vid };
        let pid: u16 = Faker.fake();
        assert!(!is_samsung_dex_candidate(vid, pid));
    }

    #[test]
    fn china_hsp_and_b5310_are_accepted() {
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, CHINA_HSP));
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, MTP_B5310));
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, UMS_B5310));
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, UNSPECIFIED));
        assert!(is_samsung_dex_candidate(SAMSUNG_VID, *S8000.start()));
    }

    #[test]
    fn parse_vid_pid_reads_s9_pair() {
        assert_eq!(parse_vid_pid("04e8:6860").unwrap(), (SAMSUNG_VID, 0x6860));
    }

    #[test]
    fn parse_vid_pid_accepts_0x_prefix() {
        assert_eq!(
            parse_vid_pid("0x04e8:0x6860").unwrap(),
            (SAMSUNG_VID, 0x6860)
        );
    }

    #[test]
    fn parse_vid_pid_rejects_missing_colon() {
        let pair = "04e86860";
        let err = parse_vid_pid(pair).expect_err("colon");
        assert!(err.contains(pair), "{err}");
        assert!(err.contains("vid:pid"), "{err}");
    }

    #[test]
    fn parse_vid_pid_rejects_non_hex_pid() {
        let err = parse_vid_pid("04e8:zzzz").expect_err("hex");
        assert!(err.contains("zzzz"), "{err}");
        assert!(err.contains("hex u16"), "{err}");
    }
}
