use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use crate::deadline::Deadline;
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
    /// Milliseconds the whole call may take, from the dial to the end
    /// of the handshake; 0 for no deadline. Past it the call is
    /// [`AdbStatus::Timeout`](crate::AdbStatus::Timeout). `tcp://` only.
    pub timeout_ms: u32,
}

/// Connect over TLS or not at all: a device that answers the handshake
/// in the clear is [`AdbStatus::TlsNotOffered`](crate::AdbStatus::TlsNotOffered),
/// and nothing is signed for it. See `libadb.h`.
pub const ADB_CONNECT_REQUIRE_TLS: u32 = 1;

#[derive(Default)]
pub(crate) struct ConnectOptions {
    pub(crate) require_tls: bool,
    pub(crate) deadline: Option<Arc<Deadline>>,
}

impl ConnectOptions {
    pub(crate) fn tcp_only(&self) -> Option<TcpOnly> {
        let why = if self.require_tls {
            "ADB_CONNECT_REQUIRE_TLS takes tcp:// only: USB carries no TLS"
        } else if self.deadline.is_some() {
            "timeout_ms takes tcp:// only: a USB transfer cannot be given a deadline"
        } else {
            return None;
        };
        Some(TcpOnly {
            why,
            deadline: self.deadline.clone(),
        })
    }

    /// # Safety
    /// `options` must be NULL or point to a structure readable for as
    /// many bytes as its `size` field says, that field included.
    pub(crate) unsafe fn from_ffi(options: *const adb_connect_options_t) -> Result<Self, String> {
        if options.is_null() {
            return Ok(Self::default());
        }
        // SAFETY: non-null, and readable as its `size` says per `# Safety`.
        let options = unsafe { read_sized(options) }?;

        let unknown = options.flags & !ADB_CONNECT_REQUIRE_TLS;
        if unknown != 0 {
            return Err(format!(
                "connect flag bits {unknown:#x} are not ones this library knows"
            ));
        }
        Ok(Self {
            require_tls: options.flags & ADB_CONNECT_REQUIRE_TLS != 0,
            deadline: Deadline::after_ms(options.timeout_ms),
        })
    }
}

/// Options for [`adb_pair_with_options`](crate::adb_pair_with_options),
/// `adb_pair_options_t` in `libadb.h`.
#[cfg(feature = "pairing")]
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy)]
pub struct adb_pair_options_t {
    /// `sizeof(adb_pair_options_t)` as the caller's header has it. A
    /// size this library does not know is refused.
    pub size: usize,
    /// None are defined yet: 0. A bit set here is refused.
    pub flags: u32,
    /// Milliseconds the whole call may take, from the dial to the end
    /// of the exchange; 0 for no deadline. Past it the call is
    /// [`AdbStatus::Timeout`](crate::AdbStatus::Timeout).
    pub timeout_ms: u32,
}

#[cfg(feature = "pairing")]
#[derive(Default)]
pub(crate) struct PairOptions {
    pub(crate) deadline: Option<Arc<Deadline>>,
}

#[cfg(feature = "pairing")]
impl PairOptions {
    /// # Safety
    /// `options` must be NULL or point to a structure readable for as
    /// many bytes as its `size` field says, that field included.
    pub(crate) unsafe fn from_ffi(options: *const adb_pair_options_t) -> Result<Self, String> {
        if options.is_null() {
            return Ok(Self::default());
        }
        // SAFETY: non-null, and readable as its `size` says per `# Safety`.
        let options = unsafe { read_sized(options) }?;

        if options.flags != 0 {
            return Err(format!(
                "pair flag bits {:#x} are not ones this library knows",
                options.flags
            ));
        }
        Ok(Self {
            deadline: Deadline::after_ms(options.timeout_ms),
        })
    }
}

/// Padding would hide an option added in its place: the size would stay
/// the same, and a library that cannot read the option would drop it.
const _: () = {
    const UNPADDED: usize = size_of::<usize>() + 2 * size_of::<u32>();
    assert!(size_of::<adb_connect_options_t>() == UNPADDED);
    #[cfg(feature = "pairing")]
    assert!(size_of::<adb_pair_options_t>() == UNPADDED);
};

/// Read an options structure whose first field is its own `size`.
///
/// # Safety
/// `options` must point to a `usize`, and to all of `T` if that `usize`
/// is `size_of::<T>()`.
unsafe fn read_sized<T: Copy>(options: *const T) -> Result<T, String> {
    // SAFETY: a `usize` is readable there, per `# Safety`.
    let size = unsafe { options.cast::<usize>().read() };
    let known = size_of::<T>();
    if size != known {
        return Err(format!(
            "options size {size} is not one this library knows ({known})"
        ));
    }
    // SAFETY: the size is `T`'s, so all of it is readable per `# Safety`.
    Ok(unsafe { options.read() })
}
