use alloc::format;
use alloc::sync::Arc;
use core::ffi::{c_char, CStr};

use libadb::keys::rsa::rand_core::OsRng;
use libadb::keys::{AdbKey, KeyName};
use libadb::pairing::{pair, Paired};
use libadb::tls::TlsClientConfig;
use libadb::transport::runtime::{Inline, Runtime};
use libadb::transport::tls::MaybeTls;
use libadb::uri::{self, Uri};

use crate::block_on::block_on;
use crate::deadline::{Deadline, DeadlineTcp};
use crate::error::{self, AdbStatus};
use crate::options::{adb_pair_options_t, PairOptions};
use crate::transport::FfiConnectError;

/// Pair with a device: put the key in `priv_key_pem` into its trusted
/// store through "Pair device with pairing code" on its Wireless
/// debugging screen (SPAKE2 inside TLS, as `adb pair` does).
///
/// `uri` is the `tcp://` pairing port shown beside the code, `pub_key`
/// the matching ADB-format public key line, and `code` what the dialog
/// shows. `guid`, `guid_cap` and `out_guid_len` receive the device's
/// GUID, with the truncate-and-report convention of
/// [`adb_connection_features`](crate::adb_connection_features).
///
/// Returns [`AdbStatus::Ok`] once the key is sent and the code has
/// proved right; the device stores the key a moment later. Blocks until
/// the exchange ends, with no timeout: [`adb_pair_with_options`] takes
/// one. See `libadb.h`.
///
/// # Safety
/// The four strings must be valid null-terminated C strings. `guid`
/// must be writable for `guid_cap` bytes when not NULL, and
/// `out_guid_len` must point to a writable `size_t` when not NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adb_pair(
    uri: *const c_char,
    priv_key_pem: *const c_char,
    pub_key: *const c_char,
    code: *const c_char,
    guid: *mut u8,
    guid_cap: usize,
    out_guid_len: *mut usize,
) -> AdbStatus {
    error::clear_last_error();
    // SAFETY: the arguments are what `# Safety` promises of them.
    unsafe {
        pair_keyed(
            uri,
            priv_key_pem,
            pub_key,
            code,
            PairOptions::default(),
            guid,
            guid_cap,
            out_guid_len,
        )
    }
}

/// [`adb_pair`] under `options`: with `timeout_ms`, one deadline over
/// the dial and the exchange, past which it is [`AdbStatus::Timeout`].
/// NULL options make it `adb_pair`. See `libadb.h`.
///
/// # Safety
/// As for [`adb_pair`]. `options` must be NULL or point to an
/// [`adb_pair_options_t`] readable for as many bytes as its `size`
/// field says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adb_pair_with_options(
    uri: *const c_char,
    priv_key_pem: *const c_char,
    pub_key: *const c_char,
    code: *const c_char,
    options: *const adb_pair_options_t,
    guid: *mut u8,
    guid_cap: usize,
    out_guid_len: *mut usize,
) -> AdbStatus {
    error::clear_last_error();
    // SAFETY: NULL or readable as its `size` says, per `# Safety`.
    let options = match unsafe { PairOptions::from_ffi(options) } {
        Ok(o) => o,
        Err(e) => return error::fail_invalid_arg(e),
    };
    // SAFETY: the arguments are what `# Safety` promises of them.
    unsafe {
        pair_keyed(
            uri,
            priv_key_pem,
            pub_key,
            code,
            options,
            guid,
            guid_cap,
            out_guid_len,
        )
    }
}

/// # Safety
/// The four strings must be NULL or valid null-terminated C strings.
/// `guid` must be writable for `guid_cap` bytes when not NULL, and
/// `out_guid_len` must point to a writable `size_t` when not NULL.
#[allow(clippy::too_many_arguments)]
unsafe fn pair_keyed(
    uri: *const c_char,
    priv_key_pem: *const c_char,
    pub_key: *const c_char,
    code: *const c_char,
    options: PairOptions,
    guid: *mut u8,
    guid_cap: usize,
    out_guid_len: *mut usize,
) -> AdbStatus {
    if uri.is_null() || priv_key_pem.is_null() || pub_key.is_null() || code.is_null() {
        return error::fail_invalid_arg("null pointer");
    }
    // SAFETY: all four are non-null, and C strings per `# Safety`.
    let (uri, priv_key_pem, pub_key, code) = unsafe {
        (
            CStr::from_ptr(uri),
            CStr::from_ptr(priv_key_pem),
            CStr::from_ptr(pub_key),
            CStr::from_ptr(code),
        )
    };
    let uri = match uri.to_str() {
        Ok(s) => s,
        Err(e) => return error::fail_invalid_arg(e),
    };
    let priv_pem = match priv_key_pem.to_str() {
        Ok(s) => s,
        Err(e) => return error::fail_invalid_arg(e),
    };
    let pub_key = match pub_key.to_str() {
        Ok(s) => s,
        Err(e) => return error::fail_invalid_arg(e),
    };
    let code = match code.to_str() {
        Ok(s) => s,
        Err(e) => return error::fail_invalid_arg(e),
    };

    let (host, port) = match uri::parse(uri) {
        Ok(Uri::Tcp { host, port }) => (host, port),
        Ok(Uri::Usb(_)) => return error::fail_invalid_uri("pairing is tcp:// only"),
        Err(e) => return error::fail_ffi_connect(FfiConnectError::Uri(e)),
    };
    if code.is_empty() {
        return error::fail_invalid_arg("pairing code is empty");
    }

    let pub_key = pub_key.trim_end_matches(['\r', '\n']);
    let (blob, name) = pub_key.split_once(' ').unwrap_or((pub_key, ""));
    let name = match KeyName::new(name) {
        Ok(n) => n,
        Err(e) => return error::fail_invalid_arg(e),
    };
    let key = match AdbKey::from_pkcs8_pem(priv_pem, &mut OsRng, name) {
        Ok(k) => k,
        Err(e) => return error::fail_auth(format!("parse private key: {e}")),
    };
    let line = key.public_key_line();
    let derived = line
        .iter()
        .position(|&b| b == b' ')
        .map_or(line, |at| &line[..at]);
    if derived != blob.as_bytes() {
        return error::fail_invalid_arg("public key does not belong to the private key");
    }

    let tls = match crate::auth::tls_config_for(&key) {
        Ok(c) => c,
        Err(e) => return error::fail_internal(e),
    };

    let deadline = options.deadline;
    let paired = match exchange(host, port, deadline.clone(), &tls, &key, code) {
        Ok(p) => p,
        Err(_) if deadline.is_some_and(|d| d.expired()) => return error::fail_timeout(),
        Err(status) => return status,
    };
    // SAFETY: `guid` and `out_guid_len` are NULL or writable as sized, per `# Safety`.
    unsafe { crate::slice::copy_out(paired.guid.as_bytes(), guid, guid_cap, out_guid_len) };
    AdbStatus::Ok
}

fn exchange(
    host: &str,
    port: u16,
    deadline: Option<Arc<Deadline>>,
    tls: &TlsClientConfig,
    key: &AdbKey,
    code: &str,
) -> Result<Paired, AdbStatus> {
    let dialled = match &deadline {
        Some(deadline) => deadline.dial(host, port),
        None => block_on(Inline::connect_tcp(host, port)),
    };
    let socket = dialled
        .and_then(|socket| DeadlineTcp::new(socket, deadline))
        .map_err(|e| error::fail_ffi_connect(FfiConnectError::Tcp(e)))?;
    let mut transport = MaybeTls::plain(socket);
    let paired =
        block_on(pair(&mut transport, tls, key, code, &mut OsRng)).map_err(error::fail_pairing)?;
    // The code was right and the key is sent: a deadline that passes
    // during the goodbye must not turn that into a timeout.
    let _ = block_on(transport.shutdown());
    Ok(paired)
}
