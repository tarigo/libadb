//! `adb_connect_with_options`: what it makes of the options structure
//! itself, whatever the build.

use std::ffi::{CStr, CString};
use std::net::TcpListener;
use std::ptr::{self, NonNull};
use std::sync::OnceLock;

#[path = "common/common.rs"]
mod common;

use common::{fake_adbd_pushing, within, Handle};

const BANNER: &str = "host::features=shell_v2,delayed_ack";

fn last_error() -> String {
    let p = adb::adb_last_error();
    assert!(!p.is_null(), "no error message was set");
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// One host key per test binary, as the PEM and the public line
/// `adb_connect_with_options` takes.
fn host_key() -> &'static (CString, CString) {
    static KEY: OnceLock<(CString, CString)> = OnceLock::new();
    KEY.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let dir_c = CString::new(dir.path().to_str().unwrap()).unwrap();
        let mut key = ptr::null_mut();
        let status =
            unsafe { adb::adb_key_load_or_generate(dir_c.as_ptr(), ptr::null(), &mut key) };
        assert_eq!(status, adb::AdbStatus::Ok, "{}", last_error());
        let pair = unsafe {
            (
                CStr::from_ptr(adb::adb_key_private_key_pem(key)).to_owned(),
                CStr::from_ptr(adb::adb_key_public_key(key)).to_owned(),
            )
        };
        unsafe { adb::adb_key_free(key) };
        pair
    })
}

fn options(flags: u32) -> adb::adb_connect_options_t {
    adb::adb_connect_options_t {
        size: size_of::<adb::adb_connect_options_t>(),
        flags,
        timeout_ms: 0,
    }
}

/// Connect to `addr` under `options`, or under none. The handle starts
/// out as a pointer that is not NULL, so a NULL afterwards is the
/// call's doing.
fn connect(
    addr: &str,
    options: Option<adb::adb_connect_options_t>,
) -> (adb::AdbStatus, *mut adb::adb_connection_t, String) {
    let uri = CString::new(format!("tcp://{addr}")).unwrap();
    let (status, conn, message) = within("the connect", move || {
        let (pem, public) = host_key();
        let banner = CString::new(BANNER).unwrap();
        let mut conn = NonNull::dangling().as_ptr();
        let status = unsafe {
            adb::adb_connect_with_options(
                uri.as_ptr(),
                pem.as_ptr(),
                public.as_ptr(),
                banner.as_ptr(),
                options.as_ref().map_or(ptr::null(), ptr::from_ref),
                &mut conn,
            )
        };
        let message = match status {
            adb::AdbStatus::Ok => String::new(),
            _ => last_error(),
        };
        (status, Handle(conn), message)
    });
    (status, conn.get(), message)
}

/// A port that tells whether anything dialled it.
struct Undialled(TcpListener);

impl Undialled {
    fn new() -> (String, Self) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        (listener.local_addr().unwrap().to_string(), Self(listener))
    }

    fn assert_undialled(&self) {
        let dialled = self.0.accept().map(|_| ());
        assert_eq!(
            dialled.map_err(|e| e.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "the call dialled before refusing its options"
        );
    }
}

fn read_hello(conn: *mut adb::adb_connection_t) {
    let dest = b"shell,v2,raw:\0";
    let mut id = 0u64;
    let status = unsafe { adb::adb_open_channel(conn, dest.as_ptr(), dest.len(), &mut id) };
    assert_eq!(status, adb::AdbStatus::Ok, "open failed: {}", last_error());
    let mut buf = [0u8; 64];
    let mut read = 0usize;
    let status = unsafe { adb::adb_read_channel(conn, id, buf.as_mut_ptr(), buf.len(), &mut read) };
    assert_eq!(status, adb::AdbStatus::Ok, "read failed: {}", last_error());
    assert_eq!(&buf[..read], b"hello");
}

#[test]
fn no_options_connect_as_adb_connect_does() {
    let (addr, _rx, _) = fake_adbd_pushing(vec![b"hello".to_vec()]);

    let (status, conn, message) = connect(&addr, None);

    assert_eq!(status, adb::AdbStatus::Ok, "connect failed: {message}");
    read_hello(conn);
    unsafe { adb::adb_connection_free(conn) };
}

#[test]
fn options_that_ask_for_nothing_connect_as_adb_connect_does() {
    let (addr, _rx, _) = fake_adbd_pushing(vec![b"hello".to_vec()]);

    let (status, conn, message) = connect(&addr, Some(options(0)));

    assert_eq!(status, adb::AdbStatus::Ok, "connect failed: {message}");
    read_hello(conn);
    unsafe { adb::adb_connection_free(conn) };
}

#[test]
fn a_size_the_library_does_not_know_is_refused_before_dialling() {
    let (addr, port) = Undialled::new();
    for size in [
        0,
        size_of::<usize>(),
        size_of::<adb::adb_connect_options_t>() + 4,
    ] {
        let unknown = adb::adb_connect_options_t { size, ..options(0) };

        let (status, conn, message) = connect(&addr, Some(unknown));

        assert_eq!(status, adb::AdbStatus::InvalidArg, "size {size}: {message}");
        assert!(conn.is_null());
        assert!(message.contains("size"), "{message}");
    }
    port.assert_undialled();
}

#[test]
fn a_flag_the_library_does_not_know_is_refused_before_dialling() {
    let (addr, port) = Undialled::new();

    let (status, conn, message) = connect(&addr, Some(options(1 << 31)));

    assert_eq!(status, adb::AdbStatus::InvalidArg, "{message}");
    assert!(conn.is_null());
    assert!(message.contains("flag"), "{message}");
    port.assert_undialled();
}

#[cfg(not(feature = "tls"))]
#[test]
fn require_tls_in_a_build_without_tls_is_refused_before_dialling() {
    let (addr, port) = Undialled::new();

    let (status, conn, message) = connect(&addr, Some(options(adb::ADB_CONNECT_REQUIRE_TLS)));

    assert_eq!(status, adb::AdbStatus::InvalidArg, "{message}");
    assert!(conn.is_null());
    assert!(message.contains("`tls` feature"), "{message}");
    port.assert_undialled();
}
