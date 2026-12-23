//! `timeout_ms` of `adb_connect_with_options`: one deadline over the
//! dial and the whole handshake. A device that stalls, wherever it
//! stalls, ends the call there with no handle left behind.

use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::ptr::{self, NonNull};
use std::sync::OnceLock;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[path = "common/common.rs"]
mod common;

#[cfg(feature = "tls")]
#[path = "tls_device/tls_device.rs"]
mod tls_device;

use common::{
    header, read_packet, scripted_adbd, within, Handle, CMD_CLSE, CMD_CNXN, CMD_OKAY, CMD_OPEN,
    CMD_WRTE, MAX_PAYLOAD, VERSION,
};

const BANNER: &str = "host::features=shell_v2";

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

struct Connected {
    status: adb::AdbStatus,
    conn: *mut adb::adb_connection_t,
    message: String,
    took: Duration,
}

/// Connect to `uri` with `timeout` for a deadline. The handle starts
/// out as a pointer that is not NULL, so a NULL afterwards is the
/// call's doing.
fn connect_with(
    uri: &str,
    pem: &'static CStr,
    public: &'static CStr,
    flags: u32,
    timeout: Duration,
) -> Connected {
    let uri = CString::new(uri).unwrap();
    let (status, conn, message, took) = within("the connect", move || {
        let banner = CString::new(BANNER).unwrap();
        let options = adb::adb_connect_options_t {
            size: size_of::<adb::adb_connect_options_t>(),
            flags,
            timeout_ms: timeout.as_millis() as u32,
        };
        let mut conn = NonNull::dangling().as_ptr();
        let started = Instant::now();
        let status = unsafe {
            adb::adb_connect_with_options(
                uri.as_ptr(),
                pem.as_ptr(),
                public.as_ptr(),
                banner.as_ptr(),
                &options,
                &mut conn,
            )
        };
        let took = started.elapsed();
        let message = match status {
            adb::AdbStatus::Ok => String::new(),
            _ => last_error(),
        };
        (status, Handle(conn), message, took)
    });
    Connected {
        status,
        conn: conn.get(),
        message,
        took,
    }
}

fn connect(uri: &str, timeout: Duration) -> Connected {
    let (pem, public) = host_key();
    connect_with(uri, pem, public, 0, timeout)
}

/// Whether the host has hung up on `stream`: everything it still sends
/// is drained first.
fn host_hung_up(stream: &mut TcpStream) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};
    let mut sink = [0u8; 4096];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return true,
            Ok(_) => {}
            // Windows says aborted once a write has met the reset.
            Err(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted) => return true,
            Err(_) => return false,
        }
    }
}

/// A device that takes the host's CNXN, lets `stall` do what it will
/// with the socket, and then reports whether the host hung up.
fn stalling_device(
    stall: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (String, JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let mut stream = common::accept(&listener);
        stream.set_nodelay(true).unwrap();
        // Set while the host is still there: macOS refuses socket
        // options once the peer has gone.
        stream.set_read_timeout(Some(common::BOUND)).unwrap();
        let (cmd, _, _) = read_packet(&mut stream).expect("the host opens with CNXN");
        assert_eq!(cmd, CMD_CNXN, "the host opens with CNXN");
        stall(&mut stream);
        host_hung_up(&mut stream)
    });
    (addr, handle)
}

fn assert_timed_out(connected: &Connected, timeout: Duration) {
    assert_eq!(
        connected.status,
        adb::AdbStatus::Timeout,
        "{}",
        connected.message
    );
    assert!(
        connected.conn.is_null(),
        "an expired connect leaves no handle"
    );
    common::assert_ended_at(connected.took, timeout);
}

#[test]
fn a_device_that_never_answers_ends_the_connect_at_the_deadline() {
    let timeout = Duration::from_millis(300);
    let (addr, device) = stalling_device(|_| {});

    let connected = connect(&format!("tcp://{addr}"), timeout);

    assert_timed_out(&connected, timeout);
    assert!(device.join().unwrap(), "the host let go of the connection");
}

#[test]
fn an_answer_that_trickles_in_does_not_push_the_deadline_back() {
    // Each byte arrives well inside the deadline, so a timeout that
    // started over with every read would never fire.
    let timeout = Duration::from_millis(400);
    let (addr, device) = stalling_device(|stream| {
        let banner = b"device::features=shell_v2";
        for byte in header(CMD_CNXN, VERSION, MAX_PAYLOAD, banner) {
            if stream.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    let connected = connect(&format!("tcp://{addr}"), timeout);

    assert_timed_out(&connected, timeout);
    assert!(device.join().unwrap(), "the host let go of the connection");
}

#[test]
fn a_connect_inside_its_deadline_leaves_no_timeout_on_the_handle() {
    // Long enough that a busy machine still connects inside it.
    let timeout = Duration::from_secs(1);
    let (addr, device) = scripted_adbd("shell_v2", move |device| {
        let open = device.recv_cmd(CMD_OPEN);
        device.send(CMD_OKAY, 1, open.arg0, &[]);
        thread::sleep(timeout + Duration::from_millis(200));
        device.send(CMD_WRTE, 1, open.arg0, b"late");
        device.recv_cmd(CMD_OKAY);
        device.recv_cmd(CMD_CLSE);
    });

    let connected = connect(&format!("tcp://{addr}"), timeout);
    assert_eq!(
        connected.status,
        adb::AdbStatus::Ok,
        "{}",
        connected.message
    );
    let conn = connected.conn;

    let dest = b"shell,v2,raw:\0";
    let mut id = 0u64;
    let status = unsafe { adb::adb_open_channel(conn, dest.as_ptr(), dest.len(), &mut id) };
    assert_eq!(status, adb::AdbStatus::Ok, "open failed: {}", last_error());
    let mut buf = [0u8; 64];
    let mut read = 0usize;
    let status = unsafe { adb::adb_read_channel(conn, id, buf.as_mut_ptr(), buf.len(), &mut read) };
    assert_eq!(
        status,
        adb::AdbStatus::Ok,
        "a read past the old deadline failed: {}",
        last_error()
    );
    assert_eq!(&buf[..read], b"late");

    unsafe { adb::adb_close_channel(conn, id) };
    unsafe { adb::adb_connection_free(conn) };
    device.join().unwrap();
}

#[test]
fn a_dial_refused_inside_the_deadline_is_connect_not_timeout() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };

    let connected = connect(&format!("tcp://127.0.0.1:{port}"), Duration::from_secs(5));

    assert_eq!(
        connected.status,
        adb::AdbStatus::Connect,
        "{}",
        connected.message
    );
    assert!(connected.conn.is_null());
}

#[test]
fn usb_is_refused_under_a_deadline_before_it_is_opened() {
    let connected = connect("usb://", Duration::from_secs(5));

    assert_eq!(
        connected.status,
        adb::AdbStatus::InvalidUri,
        "{}",
        connected.message
    );
    assert!(connected.conn.is_null());
    assert!(
        connected.message.contains("tcp://"),
        "{}",
        connected.message
    );
}

#[test]
fn a_uri_that_does_not_parse_is_still_invalid_uri_under_a_deadline() {
    let connected = connect("tcp://no-port", Duration::from_secs(5));

    assert_eq!(
        connected.status,
        adb::AdbStatus::InvalidUri,
        "{}",
        connected.message
    );
    assert!(connected.conn.is_null());
}

#[test]
fn the_status_matches_the_header() {
    assert_eq!(
        adb::AdbStatus::Timeout as i32,
        15,
        "must match ADB_ERR_TIMEOUT in libadb.h"
    );
}

#[cfg(feature = "tls")]
mod over_tls {
    use super::*;
    use common::{CMD_STLS, STLS_VERSION};
    use tls_device::KeyPolicy;

    fn connect_requiring_tls(addr: &str, timeout: Duration) -> Connected {
        let key = tls_device::host_key();
        connect_with(
            &format!("tcp://{addr}"),
            &key.pem,
            &key.public,
            adb::ADB_CONNECT_REQUIRE_TLS,
            timeout,
        )
    }

    #[test]
    fn a_device_that_stalls_inside_the_tls_handshake_ends_at_the_deadline() {
        let timeout = Duration::from_millis(300);
        let (addr, device) = stalling_device(|stream| {
            stream
                .write_all(&header(CMD_STLS, STLS_VERSION, 0, &[]))
                .unwrap();
            let (cmd, _, _) = read_packet(stream).expect("the host answers STLS");
            assert_eq!(cmd, CMD_STLS, "the host answers STLS with STLS");
        });

        let connected = connect_requiring_tls(&addr, timeout);

        assert_timed_out(&connected, timeout);
        assert!(device.join().unwrap(), "the host let go of the connection");
    }

    #[test]
    fn a_device_that_demands_tls_is_served_inside_the_deadline() {
        let key = tls_device::host_key();
        let (addr, device) =
            tls_device::spawn(KeyPolicy::Trust(key.spki.clone()), vec![b"hello".to_vec()]);

        let connected = connect_requiring_tls(&addr, Duration::from_secs(5));
        assert_eq!(
            connected.status,
            adb::AdbStatus::Ok,
            "{}",
            connected.message
        );
        let conn = connected.conn;

        let dest = b"shell,v2,raw:\0";
        let mut id = 0u64;
        let status = unsafe { adb::adb_open_channel(conn, dest.as_ptr(), dest.len(), &mut id) };
        assert_eq!(status, adb::AdbStatus::Ok, "open failed: {}", last_error());
        let mut buf = [0u8; 64];
        let mut read = 0usize;
        let status =
            unsafe { adb::adb_read_channel(conn, id, buf.as_mut_ptr(), buf.len(), &mut read) };
        assert_eq!(status, adb::AdbStatus::Ok, "read failed: {}", last_error());
        assert_eq!(&buf[..read], b"hello");

        unsafe { adb::adb_close_channel(conn, id) };
        unsafe { adb::adb_connection_free(conn) };
        let (_, served) = device.join().unwrap();
        assert!(served.is_some(), "the session ran inside TLS");
    }
}
