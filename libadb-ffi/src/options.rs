use alloc::format;
use alloc::string::String;

use crate::transport::TcpOnly;

/// Options for [`adb_connect_with_options`](crate::adb_connect_with_options),
/// `adb_connect_options_t` in `libadb.h`.
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy)]
pub struct adb_connect_options_t {
    /// `sizeof(adb_connect_options_t)` as the caller's header has it.
    /// A size this library does not know is refused, so an option it
    /// cannot read is never dropped.
    pub size: usize,
    /// `ADB_CONNECT_*` bits, 0 for none. An unknown bit is refused.
    pub flags: u32,
}

/// Connect over TLS or not at all: a device that answers the handshake
/// in the clear is [`AdbStatus::TlsNotOffered`](crate::AdbStatus::TlsNotOffered),
/// and nothing is signed for it. See `libadb.h`.
pub const ADB_CONNECT_REQUIRE_TLS: u32 = 1;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ConnectOptions {
    pub(crate) require_tls: bool,
}

impl ConnectOptions {
    pub(crate) fn tcp_only(&self) -> Option<TcpOnly> {
        self.require_tls.then_some(TcpOnly {
            why: "ADB_CONNECT_REQUIRE_TLS takes tcp:// only: USB carries no TLS",
        })
    }

    /// # Safety
    /// `options` must be NULL or point to a structure readable for as
    /// many bytes as its `size` field says, that field included.
    pub(crate) unsafe fn from_ffi(options: *const adb_connect_options_t) -> Result<Self, String> {
        if options.is_null() {
            return Ok(Self::default());
        }
        // SAFETY: `size` is the first field, readable per `# Safety`.
        let size = unsafe { (&raw const (*options).size).read() };
        let known = size_of::<adb_connect_options_t>();
        if size != known {
            return Err(format!(
                "options size {size} is not one this library knows ({known})"
            ));
        }
        // SAFETY: readable for `size` bytes, which is all of it.
        let options = unsafe { &*options };

        let unknown = options.flags & !ADB_CONNECT_REQUIRE_TLS;
        if unknown != 0 {
            return Err(format!(
                "connect flag bits {unknown:#x} are not ones this library knows"
            ));
        }
        Ok(Self {
            require_tls: options.flags & ADB_CONNECT_REQUIRE_TLS != 0,
        })
    }
}
