//! `adb_pair_with_options`: the pairing exchange under a deadline. A
//! device that stalls ends the call there, having learned no key.

#![cfg(feature = "pairing")]

use std::ffi::{CStr, CString};
use std::io::Read;
use std::net::TcpListener;
use std::ptr;
use std::sync::LazyLock;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use libadb::keys::rsa::rand_core::OsRng;
use libadb::keys::{AdbKey, KeyName};

#[path = "common/common.rs"]
mod common;

#[path = "pairing_device/pairing_device.rs"]
mod pairing_device;

use common::within;
use pairing_device::{spawn_pairing_device, spawn_pairing_device_that, Conduct, DEVICE_GUID};

const CODE: &str = "592781";

struct HostKey {
    pem: CString,
    public: CString,
}

/// One host key per test binary: generating it is the slow part.
static HOST: LazyLock<HostKey> = LazyLock::new(|| {
    let key = AdbKey::generate(&mut OsRng, KeyName::new("unit@test").unwrap()).unwrap();
    HostKey {
        pem: CString::new(key.to_pkcs8_pem().unwrap().as_str()).unwrap(),
        public: CString::new(key.public_key_line()).unwrap(),
    }
});

fn last_error() -> String {
    let p = adb::adb_last_error();
    assert!(!p.is_null(), "no error message was set");
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

struct Paired {
    status: adb::AdbStatus,
    guid: Vec<u8>,
    message: String,
    took: Duration,
}

fn options(timeout: Duration) -> adb::adb_pair_options_t {
    adb::adb_pair_options_t {
        size: size_of::<adb::adb_pair_options_t>(),
        flags: 0,
        timeout_ms: timeout.as_millis() as u32,
    }
}

fn pair(addr: &str, options: Option<adb::adb_pair_options_t>) -> Paired {
    let uri = CString::new(format!("tcp://{addr}")).unwrap();
    // Generated before the clock starts, or `took` would count it.
    let host = &*HOST;
    within("the pairing", move || {
        let code = CString::new(CODE).unwrap();
        let mut guid = vec![0u8; 64];
        let mut len = 0usize;
        let started = Instant::now();
        let status = unsafe {
            adb::adb_pair_with_options(
                uri.as_ptr(),
                host.pem.as_ptr(),
                host.public.as_ptr(),
                code.as_ptr(),
                options.as_ref().map_or(ptr::null(), ptr::from_ref),
                guid.as_mut_ptr(),
                guid.len(),
                &mut len,
            )
        };
        let took = started.elapsed();
        guid.truncate(len);
        let message = match status {
            adb::AdbStatus::Ok => String::new(),
            _ => last_error(),
        };
        Paired {
            status,
            guid,
            message,
            took,
        }
    })
}

fn assert_timed_out(paired: &Paired, timeout: Duration) {
    assert_eq!(paired.status, adb::AdbStatus::Timeout, "{}", paired.message);
    assert!(
        paired.took >= timeout,
        "gave up after {:?}, before the {timeout:?} it was given",
        paired.took
    );
}

/// A pairing port that takes the connection and never says a word of
/// TLS. Reports whether the host hung up on it.
fn silent_port() -> (String, JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(common::BOUND)).unwrap();
        let mut sink = [0u8; 4096];
        loop {
            match stream.read(&mut sink) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => return e.kind() == std::io::ErrorKind::ConnectionReset,
            }
        }
    });
    (addr, handle)
}

#[test]
fn the_right_code_pairs_inside_the_deadline() {
    let (addr, device) = spawn_pairing_device(CODE);

    let paired = pair(&addr, Some(options(Duration::from_secs(5))));

    assert_eq!(paired.status, adb::AdbStatus::Ok, "{}", paired.message);
    assert_eq!(paired.guid, DEVICE_GUID.as_bytes());
    let outcome = device.join().unwrap();
    assert_eq!(
        outcome.learned_key.as_deref(),
        Some(HOST.public.to_str().unwrap())
    );
}

#[test]
fn a_goodbye_that_cannot_go_out_leaves_the_pairing_ok() {
    // The code was right and the key is sent: reporting the close would
    // send the caller back to a port that is gone.
    let (addr, device) = spawn_pairing_device_that(CODE, Conduct::ResetAfterAnswer);

    let paired = pair(&addr, Some(options(Duration::from_secs(5))));

    assert_eq!(paired.status, adb::AdbStatus::Ok, "{}", paired.message);
    assert_eq!(paired.guid, DEVICE_GUID.as_bytes());
    device.join().unwrap();
}

#[test]
fn no_options_pair_as_adb_pair_does() {
    let (addr, device) = spawn_pairing_device(CODE);

    let paired = pair(&addr, None);

    assert_eq!(paired.status, adb::AdbStatus::Ok, "{}", paired.message);
    assert_eq!(paired.guid, DEVICE_GUID.as_bytes());
    assert!(device.join().unwrap().opened);
}

#[test]
fn a_port_that_never_starts_tls_ends_the_pairing_at_the_deadline() {
    let timeout = Duration::from_millis(300);
    let (addr, port) = silent_port();

    let paired = pair(&addr, Some(options(timeout)));

    assert_timed_out(&paired, timeout);
    assert!(port.join().unwrap(), "the host let go of the connection");
}

#[test]
fn a_device_that_stalls_mid_exchange_ends_the_pairing_at_the_deadline() {
    let timeout = Duration::from_millis(500);
    let (addr, device) = spawn_pairing_device_that(CODE, Conduct::Stall);

    let paired = pair(&addr, Some(options(timeout)));

    assert_timed_out(&paired, timeout);
    let outcome = device.join().unwrap();
    assert!(outcome.host_left, "the host let go of the connection");
    assert!(outcome.learned_key.is_none());
}

#[test]
fn a_size_the_library_does_not_know_is_refused_before_dialling() {
    // Nothing listens here, so a call that dialled would be `Connect`.
    let addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let unknown = adb::adb_pair_options_t {
        size: size_of::<adb::adb_pair_options_t>() + 8,
        ..options(Duration::ZERO)
    };

    let paired = pair(&addr, Some(unknown));

    assert_eq!(
        paired.status,
        adb::AdbStatus::InvalidArg,
        "{}",
        paired.message
    );
    assert!(paired.message.contains("size"), "{}", paired.message);
}

#[test]
fn a_flag_the_library_does_not_know_is_refused_before_dialling() {
    // As for the size: nothing listens here.
    let addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let unknown = adb::adb_pair_options_t {
        flags: 1,
        ..options(Duration::ZERO)
    };

    let paired = pair(&addr, Some(unknown));

    assert_eq!(
        paired.status,
        adb::AdbStatus::InvalidArg,
        "{}",
        paired.message
    );
    assert!(paired.message.contains("flag"), "{}", paired.message);
}

#[test]
fn a_closed_pairing_port_inside_the_deadline_is_connect_not_timeout() {
    let addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };

    let paired = pair(&addr, Some(options(Duration::from_secs(5))));

    assert_eq!(paired.status, adb::AdbStatus::Connect, "{}", paired.message);
}
