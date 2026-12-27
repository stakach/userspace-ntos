//! What `FsRtlNotifyVolumeEvent` tells the drivers that watch a volume's device.

type Guid = [u8; 16];

const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
    let (a, b, c, d) = (
        data1.to_le_bytes(),
        data2.to_le_bytes(),
        data3.to_le_bytes(),
        data4,
    );
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

const LATE: [u8; 8] = [0x8f, 0xfd, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32];
const EARLY: [u8; 8] = [0x8f, 0xef, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32];

/// The `GUID_IO_VOLUME_*` of an `FSRTL_VOLUME_*` code.
pub const fn event_guid(code: u32) -> Option<Guid> {
    Some(match code {
        1 => guid(0xd16a55e8, 0x1059, 0x11d2, LATE),
        2 => guid(0xe3c5b178, 0x105d, 0x11d2, LATE),
        3 => guid(0x50708874, 0xc9af, 0x11d1, EARLY),
        4 => guid(
            0xae2eed10,
            0x0ba8,
            0x11d2,
            [0x8f, 0xfb, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
        ),
        5 => guid(0x9a8c3d68, 0xd0cb, 0x11d1, EARLY),
        6 => guid(0xb5804878, 0x1a96, 0x11d2, LATE),
        7 => guid(
            0x799a0960,
            0x0a0b,
            0x4e03,
            [0xad, 0x88, 0x2f, 0xa7, 0xc6, 0xce, 0x74, 0x8a],
        ),
        8 => guid(
            0xf3bfff82,
            0xf3de,
            0x48d2,
            [0xaf, 0x95, 0x45, 0x7f, 0x80, 0xb7, 0x63, 0xf2],
        ),
        9 => guid(
            0x873113ca,
            0x1486,
            0x4508,
            [0x82, 0xac, 0xc3, 0xb2, 0xe5, 0x29, 0x7a, 0xaa],
        ),
        10 => guid(
            0x411ad84f,
            0x433e,
            0x4dc2,
            [0xa5, 0xae, 0x4a, 0x2d, 0x1a, 0x2d, 0xe6, 0x54],
        ),
        11 => guid(
            0x3ab9a0d2,
            0xef80,
            0x45cf,
            [0x8c, 0xdc, 0xcb, 0xe0, 0x2a, 0x21, 0x29, 0x06],
        ),
        12 => guid(
            0xc79eb16e,
            0x0dac,
            0x4e7a,
            [0xa8, 0x6c, 0xb2, 0x5c, 0xee, 0xaa, 0x88, 0xf6],
        ),
        13 => guid(
            0x3a1625be,
            0xad03,
            0x49f1,
            [0x8e, 0xf8, 0x6b, 0xba, 0xc1, 0x82, 0xd1, 0xfd],
        ),
        14 => guid(
            0xa2e5fc86,
            0xd5cd,
            0x4038,
            [0xb2, 0xe3, 0x44, 0x45, 0x06, 0x5c, 0x23, 0x77],
        ),
        _ => return None,
    })
}

/// `TARGET_DEVICE_CUSTOM_NOTIFICATION` without data of its own.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustomNotification {
    version: u16,
    size: u16,
    event: Guid,
    /// Zero: the I/O manager fills it in for each receiver.
    file_object: u64,
    name_offset: i32,
    data: u32,
}

const _: () = {
    assert!(core::mem::offset_of!(CustomNotification, file_object) == 0x18);
    assert!(core::mem::size_of::<CustomNotification>() == 0x28);
};

impl CustomNotification {
    pub const fn new(event: Guid) -> Self {
        Self {
            version: 1,
            size: core::mem::size_of::<Self>() as u16,
            event,
            file_object: 0,
            name_offset: -1,
            data: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_of_the_wdk_has_its_own_event() {
        for code in 1..=14 {
            assert!(event_guid(code).is_some());
            assert!((1..code).all(|other| event_guid(other) != event_guid(code)));
        }
        assert_eq!((event_guid(0), event_guid(15)), (None, None));
        let mount = event_guid(6).unwrap();
        assert_eq!(mount[..8], [0x78, 0x48, 0x80, 0xb5, 0x96, 0x1a, 0xd2, 0x11]);
    }
}
