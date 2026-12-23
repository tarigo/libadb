//! A device serving its pairing port, for driving `adb_pair`: the
//! server side of the exchange, blocking on its own thread over
//! `rustls`' own stream, driving the protocol by hand.
//!
//! It shares the SPAKE2 primitive with the client, the one piece that
//! cannot be written twice here; the core pins that primitive against
//! vectors of its own. Everything around it — the exporter, the
//! framing, the cipher, the `PeerInfo` — the two sides reach
//! independently.

#![allow(dead_code)]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use libadb::keys::rsa::rand_core::OsRng;
use libadb::keys::{cert, AdbKey, KeyName};
use libadb::pairing::{Role, Spake2};
use libadb::tls::rustls;
use libadb::tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use libadb::tls::rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use libadb::tls::rustls::{DistinguishedName, ServerConfig, ServerConnection, StreamOwned};

const EXPORTER_LABEL: &[u8] = b"adb-label\0";
const CLIENT_NAME: &[u8] = b"adb pair client\0";
const SERVER_NAME: &[u8] = b"adb pair server\0";
/// The GUID the fake device answers with.
pub const DEVICE_GUID: &str = "adb-fake-device-guid";

/// How far the device lets the exchange run.
#[derive(Clone, Copy)]
pub enum Conduct {
    /// Play its part to the end.
    Serve,
    /// Hang up after reading the host's SPAKE2 message, as a device
    /// whose dialog was dismissed would.
    QuitEarly,
    /// Read the host's SPAKE2 message and answer nothing, holding the
    /// connection until the host lets go of it.
    Stall,
    /// Wait for the host's key, answer, and go away with a reset, so
    /// that the host's goodbye has nowhere to go.
    ResetAfterAnswer,
}

/// What the device came away with.
#[derive(Debug, Default)]
pub struct DeviceOutcome {
    /// The public key the host offered, as the device read it.
    pub learned_key: Option<String>,
    /// Whether the device could open the host's message at all.
    pub opened: bool,
    /// Whether the device, waiting on the host, saw it hang up.
    pub host_left: bool,
}

#[derive(Debug)]
struct AcceptAnyClient {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ClientCertVerifier for AcceptAnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The pairing server's throwaway certificate, minted once per test
/// binary rather than per run: what it proves does not depend on it
/// being fresh.
fn device_identity() -> &'static (CertificateDer<'static>, PrivateKeyDer<'static>) {
    static IDENTITY: OnceLock<(CertificateDer<'static>, PrivateKeyDer<'static>)> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let key = AdbKey::generate(&mut OsRng, KeyName::new("device@fake").unwrap()).unwrap();
        let der = cert::build(&key, &mut OsRng).unwrap();
        let pkcs8 = key.to_pkcs8_der().unwrap();
        (
            CertificateDer::from(der),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec())),
        )
    })
}

fn device_config() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (cert, key) = device_identity();
    let config = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(AcceptAnyClient { provider }))
        .with_single_cert(vec![cert.clone()], key.clone_key())
        .unwrap();
    Arc::new(config)
}

/// A device serving its pairing port, with `code` on its screen.
pub fn spawn_pairing_device(code: &'static str) -> (String, JoinHandle<DeviceOutcome>) {
    spawn_pairing_device_that(code, Conduct::Serve)
}

/// The same, with a say in how far the exchange gets.
pub fn spawn_pairing_device_that(
    code: &'static str,
    conduct: Conduct,
) -> (String, JoinHandle<DeviceOutcome>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    // Minted before the host can dial: a test that gives the host a
    // deadline must not spend it on the device making its certificate.
    let config = device_config();

    let handle = std::thread::spawn(move || {
        let socket = crate::common::accept(&listener);
        // Set while the host is still there: macOS refuses socket
        // options once the peer has gone.
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut tls = StreamOwned::new(conn, socket);
        let mut outcome = DeviceOutcome::default();

        // Reading drives the handshake to completion, which the
        // exporter needs.
        let mut header = [0u8; 6];
        if let Err(e) = tls.read_exact(&mut header) {
            outcome.host_left = hung_up(&e);
            return outcome;
        }

        let mut exported = [0u8; 64];
        tls.conn
            .export_keying_material(&mut exported, EXPORTER_LABEL, None)
            .unwrap();
        let mut password = code.as_bytes().to_vec();
        password.extend_from_slice(&exported);

        // The host's SPAKE2 message, whose header we already have.
        assert_eq!(header, [1, 0, 0, 0, 0, 32], "a 32-byte SPAKE2 packet");
        let mut theirs = [0u8; 32];
        tls.read_exact(&mut theirs).unwrap();
        if let Conduct::QuitEarly = conduct {
            // Dropping the stream is the hang-up: no close_notify, as
            // a dialog dismissed mid-exchange gives none either.
            return outcome;
        }
        if let Conduct::Stall = conduct {
            let mut sink = [0u8; 64];
            outcome.host_left = loop {
                match tls.read(&mut sink) {
                    Ok(0) => break true,
                    Ok(_) => {}
                    Err(e) => break hung_up(&e),
                }
            };
            return outcome;
        }

        let spake2 = Spake2::new(Role::Bob, SERVER_NAME, CLIENT_NAME, &password, &mut OsRng);
        tls.write_all(&frame(0, spake2.message())).unwrap();
        tls.flush().unwrap();

        let key_material = spake2.finish(&theirs).unwrap();
        let mut cipher = DeviceCipher::new(&key_material[..]);

        // adbd sends its half before it reads ours. That order is what
        // lets a host tell a wrong code apart from a device that quit:
        // the block arrives, and will not open.
        let mut answer = vec![0u8; 8192];
        answer[0] = 1;
        answer[1..1 + DEVICE_GUID.len()].copy_from_slice(DEVICE_GUID.as_bytes());
        let sealed = cipher.seal(&answer);
        if let Conduct::ResetAfterAnswer = conduct {
            // Closing over bytes nobody read is what sends a reset, and
            // the host must be done writing them by then.
            let mut unread = vec![0u8; 16 * 1024];
            let started = std::time::Instant::now();
            loop {
                let arrived = tls.sock.peek(&mut unread).unwrap();
                if arrived >= sealed.len() {
                    break;
                }
                assert_ne!(arrived, 0, "the host left before its key was sent");
                assert!(
                    started.elapsed() < crate::common::BOUND,
                    "the host's key never came whole"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            tls.write_all(&frame(1, &sealed)).unwrap();
            tls.flush().unwrap();
            return outcome;
        }
        tls.write_all(&frame(1, &sealed)).unwrap();
        tls.flush().unwrap();

        let mut header = [0u8; 6];
        if tls.read_exact(&mut header).is_err() {
            return outcome;
        }
        let len = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
        let mut sealed = vec![0u8; len];
        tls.read_exact(&mut sealed).unwrap();

        if let Ok(block) = cipher.open(&sealed) {
            outcome.opened = true;
            assert_eq!(block.len(), 8192, "the host pads to the full size");
            assert_eq!(block[0], 0, "type 0 is an RSA public key");
            let end = block[1..].iter().position(|&b| b == 0).unwrap();
            outcome.learned_key = Some(String::from_utf8(block[1..1 + end].to_vec()).unwrap());
        }
        // A device that could not read the block has nothing more to say.
        outcome
    });

    (addr, handle)
}

/// Whether a failed read is the host gone, rather than the device's
/// own patience running out.
fn hung_up(error: &std::io::Error) -> bool {
    !matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![1u8, kind];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The device's own cipher, written out here rather than borrowed, so
/// the nonce and the key derivation are agreed on twice.
struct DeviceCipher {
    key: aes_gcm::Aes128Gcm,
    encrypt_counter: u64,
    decrypt_counter: u64,
}

impl DeviceCipher {
    fn new(key_material: &[u8]) -> Self {
        use aes_gcm::KeyInit;
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, key_material);
        let mut key = [0u8; 16];
        hk.expand(b"adb pairing_auth aes-128-gcm key", &mut key)
            .unwrap();
        Self {
            key: aes_gcm::Aes128Gcm::new(&key.into()),
            encrypt_counter: 0,
            decrypt_counter: 0,
        }
    }

    fn nonce(counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&counter.to_le_bytes());
        n
    }

    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::Aead;
        let n = Self::nonce(self.encrypt_counter);
        self.encrypt_counter += 1;
        self.key
            .encrypt(aes_gcm::Nonce::from_slice(&n), plaintext)
            .unwrap()
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
        use aes_gcm::aead::Aead;
        let n = Self::nonce(self.decrypt_counter);
        let out = self
            .key
            .decrypt(aes_gcm::Nonce::from_slice(&n), ciphertext)
            .map_err(|_| ())?;
        self.decrypt_counter += 1;
        Ok(out)
    }
}
