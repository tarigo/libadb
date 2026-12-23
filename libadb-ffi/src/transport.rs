use alloc::sync::Arc;
use embedded_io::ErrorType;

use libadb::transport::any::{self, ConnectError};
use libadb::transport::common::Transport;
use libadb::transport::runtime::Inline;
use libadb::transport::runtime::Runtime;
use libadb::transport::tcp::BlockingTcp;
use libadb::transport::uri::{self, Uri};
use libadb::transport::UsbBackend;

use crate::deadline::{Deadline, DeadlineTcp};

#[cfg(feature = "nusb")]
type Backend = libadb::transport::nusb::Nusb;

#[cfg(all(feature = "rusb", not(feature = "nusb")))]
type Backend = libadb::transport::rusb::Rusb;

#[cfg(not(any(feature = "nusb", feature = "rusb")))]
type Backend = libadb::transport::common::NoUsb;

type Usb = <Backend as UsbBackend<Inline>>::Transport;

#[cfg(feature = "tls")]
pub(crate) type FfiTcp = libadb::transport::tls::MaybeTls<DeadlineTcp>;
#[cfg(not(feature = "tls"))]
pub(crate) type FfiTcp = DeadlineTcp;

pub(crate) type FfiTransport = Transport<FfiTcp, Usb>;
pub(crate) type FfiTransportError = <FfiTransport as ErrorType>::Error;
pub(crate) type FfiConnectError = ConnectError<<Backend as UsbBackend<Inline>>::Error>;

fn tcp(plain: DeadlineTcp) -> FfiTcp {
    #[cfg(feature = "tls")]
    {
        libadb::transport::tls::MaybeTls::plain(plain)
    }
    #[cfg(not(feature = "tls"))]
    {
        plain
    }
}

pub(crate) struct TcpOnly {
    pub(crate) why: &'static str,
    pub(crate) deadline: Option<Arc<Deadline>>,
}

pub(crate) enum OpenError {
    Connect(FfiConnectError),
    TcpOnly(&'static str),
}

pub(crate) fn connect(
    uri: &str,
    tcp_only: Option<&TcpOnly>,
) -> Result<(FfiTransport, Option<BlockingTcp>), OpenError> {
    let Some(only) = tcp_only else {
        let opened = crate::block_on::block_on(any::connect::<Inline, Backend>(uri));
        return match opened.map_err(OpenError::Connect)? {
            Transport::Tcp(plain) => with_socket(plain, None),
            Transport::Usb(usb) => Ok((Transport::Usb(usb), None)),
        };
    };
    let parsed = uri::parse(uri).map_err(|e| OpenError::Connect(ConnectError::Uri(e)))?;
    let Uri::Tcp { host, port } = parsed else {
        return Err(OpenError::TcpOnly(only.why));
    };
    let dialled = match &only.deadline {
        Some(deadline) => deadline.dial(host, port),
        None => crate::block_on::block_on(Inline::connect_tcp(host, port)),
    };
    let plain = dialled.map_err(|e| OpenError::Connect(ConnectError::Tcp(e)))?;
    with_socket(plain, only.deadline.clone())
}

fn with_socket(
    plain: BlockingTcp,
    deadline: Option<Arc<Deadline>>,
) -> Result<(FfiTransport, Option<BlockingTcp>), OpenError> {
    let socket = plain.clone();
    let plain =
        DeadlineTcp::new(plain, deadline).map_err(|e| OpenError::Connect(ConnectError::Tcp(e)))?;
    Ok((Transport::Tcp(tcp(plain)), Some(socket)))
}
