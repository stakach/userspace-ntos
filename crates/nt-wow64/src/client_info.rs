//! What USER keeps in the 32-bit TEB for the thread's 32-bit `user32`.

/// `CLIENTINFO` of a 32-bit thread, in `Teb32::win32_client_info`. Only the fields that the
/// executive gives a new GUI thread have names.
#[repr(C)]
pub struct ClientInfo32 {
    _rsvd_00: [u32; 6],
    /// The thread's `DESKTOPINFO`, at its client address.
    pub desktop_info: u32,
    /// Server address minus client address in the desktop heap.
    pub client_delta: u32,
    _rsvd_20: [u32; 7],
    /// The thread's `CLIENTTHREADINFO`, at its client address.
    pub client_thread_info: u32,
    _rsvd_40: [u32; 9],
    pub keyboard_layout: u32,
    pub code_page: u16,
    _rsvd_6a: [u8; 0xF8 - 0x6A],
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(ClientInfo32, desktop_info) == 0x18);
    assert!(offset_of!(ClientInfo32, client_delta) == 0x1C);
    assert!(offset_of!(ClientInfo32, client_thread_info) == 0x3C);
    assert!(offset_of!(ClientInfo32, keyboard_layout) == 0x64);
    assert!(offset_of!(ClientInfo32, code_page) == 0x68);
    assert!(size_of::<ClientInfo32>() == 0xF8);
};
