//! `adb_connect_with_options` under `ADB_CONNECT_REQUIRE_TLS`: a device
//! that asks for TLS is served, and one that answers in the clear is
//! refused before anything is signed for it.

#![cfg(feature = "tls")]

use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::ptr::NonNull;
use std::thread::{self, JoinHandle};

#[path = "common/common.rs"]
mod common;

#[path = "tls_device/tls_device.rs"]
mod tls_device;

use common::{header, read_packet, within, Handle, CMD_CNXN, MAX_PAYLOAD, VERSION};
use tls_device::{host_key, KeyPolicy};

const BANNER: &str = "host::features=shell_v2,delayed_ack";
const CMD_AUTH: u32 = 0x4854_5541;
const AUTH_TOKEN: u32 = 1;

fn last_error() -> String {
    let p = adb::adb_last_error();
    assert!(!p.is_null(), "no error message was set");
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Connect to `uri` with TLS required. The handle starts out as a
/// pointer that is not NULL, so a NULL afterwards is the call's doing.
fn connect_requiring_tls(uri: &str) -> (adb::AdbStatus, *mut adb::adb_connection_t, String) {
    let uri = CString::new(uri).unwrap();
    let (status, conn, message) = within("the connect", move || {
        let key = host_key();
        let banner = CString::new(BANNER).unwrap();
        let options = adb::adb_connect_options_t {
            size: size_of::<adb::adb_connect_options_t>(),
            flags: adb::ADB_CONNECT_REQUIRE_TLS,
            timeout_ms: 0,
        };
        let mut conn = NonNull::dangling().as_ptr();
        let status = unsafe {
            adb::adb_connect_with_options(
                uri.as_ptr(),
                key.pem.as_ptr(),
                key.public.as_ptr(),
                banner.as_ptr(),
                &options,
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

/// A device on a plain port: it answers the host's CNXN with `reply`
/// and gives back the command of whatever the host sends next, or
/// `None` if the host hangs up instead.
fn plain_device(reply: Vec<u8>) -> (String, JoinHandle<Option<u32>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (cmd, _, _) = read_packet(&mut stream).expect("the host opens with CNXN");
        assert_eq!(cmd, CMD_CNXN, "the host opens with CNXN");
        stream.write_all(&reply).unwrap();

        let mut h = [0u8; 24];
        stream
            .read_exact(&mut h)
            .ok()
            .map(|()| u32::from_le_bytes([h[0], h[1], h[2], h[3]]))
    });
    (addr, handle)
}

#[test]
fn a_device_that_demands_tls_is_served_under_require_tls() {
    let key = host_key();
    let (addr, device) =
        tls_device::spawn(KeyPolicy::Trust(key.spki.clone()), vec![b"hello".to_vec()]);

    let (status, conn, message) = connect_requiring_tls(&format!("tcp://{addr}"));
    assert_eq!(status, adb::AdbStatus::Ok, "connect failed: {message}");

    let dest = b"shell,v2,raw:\0";
    let mut id = 0u64;
    let status = unsafe { adb::adb_open_channel(conn, dest.as_ptr(), dest.len(), &mut id) };
    assert_eq!(status, adb::AdbStatus::Ok, "open failed: {}", last_error());
    let mut buf = [0u8; 64];
    let mut read = 0usize;
    let status = unsafe { adb::adb_read_channel(conn, id, buf.as_mut_ptr(), buf.len(), &mut read) };
    assert_eq!(status, adb::AdbStatus::Ok, "read failed: {}", last_error());
    assert_eq!(&buf[..read], b"hello");

    let status = unsafe { adb::adb_close_channel(conn, id) };
    assert_eq!(status, adb::AdbStatus::Ok, "close failed: {}", last_error());
    unsafe { adb::adb_connection_free(conn) };

    let (report, served) = device.join().unwrap();
    assert!(!report.refused_key);
    assert!(served.is_some(), "the session ran inside TLS");
}

#[test]
fn a_token_sent_in_the_clear_is_left_unsigned_under_require_tls() {
    // Signing it is what a peer in the middle wants: the signature is
    // good for the device the token came from.
    let (addr, device) = plain_device(header(CMD_AUTH, AUTH_TOKEN, 0, &[7u8; 20]));

    let (status, conn, message) = connect_requiring_tls(&format!("tcp://{addr}"));

    assert_eq!(status, adb::AdbStatus::TlsNotOffered, "{message}");
    assert!(conn.is_null(), "a refused connect leaves no handle");
    assert_eq!(
        device.join().unwrap(),
        None,
        "the host hung up without a signature or a key"
    );
}

#[test]
fn a_device_that_connects_in_the_clear_is_refused_under_require_tls() {
    let banner = b"device::features=shell_v2";
    let (addr, device) = plain_device(header(CMD_CNXN, VERSION, MAX_PAYLOAD, banner));

    let (status, conn, message) = connect_requiring_tls(&format!("tcp://{addr}"));

    assert_eq!(status, adb::AdbStatus::TlsNotOffered, "{message}");
    assert!(conn.is_null(), "a refused connect leaves no handle");
    assert_eq!(device.join().unwrap(), None, "the host hung up");
}

#[test]
fn usb_is_refused_under_require_tls_before_it_is_opened() {
    let (status, conn, message) = connect_requiring_tls("usb://");

    assert_eq!(status, adb::AdbStatus::InvalidUri, "{message}");
    assert!(conn.is_null());
    assert!(message.contains("tcp://"), "{message}");
}

#[test]
fn the_status_and_the_flag_match_the_header() {
    assert_eq!(
        adb::AdbStatus::TlsNotOffered as i32,
        14,
        "must match ADB_ERR_TLS_NOT_OFFERED in libadb.h"
    );
    assert_eq!(
        adb::ADB_CONNECT_REQUIRE_TLS,
        1,
        "must match ADB_CONNECT_REQUIRE_TLS in libadb.h"
    );
}
