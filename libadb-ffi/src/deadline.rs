use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::io::{self, ErrorKind};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Instant;

use embedded_io::ErrorType;
use embedded_io_async::{Read, Write};
use libadb::transport::tcp::BlockingTcp;
use libadb::transport::{ReadCancelSafety, Splittable};

pub(crate) struct Deadline {
    at: Instant,
    armed: AtomicBool,
    expired: AtomicBool,
}

impl Deadline {
    pub(crate) fn after_ms(ms: u32) -> Option<Arc<Self>> {
        (ms > 0).then(|| {
            Arc::new(Self {
                at: Instant::now() + Duration::from_millis(u64::from(ms)),
                armed: AtomicBool::new(true),
                expired: AtomicBool::new(false),
            })
        })
    }

    pub(crate) fn expired(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }

    fn left(&self) -> io::Result<Duration> {
        let left = self.at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.expired.store(true, Ordering::SeqCst);
            return Err(io::Error::new(ErrorKind::TimedOut, "deadline passed"));
        }
        Ok(left)
    }

    pub(crate) fn lift(&self, socket: &TcpStream) -> io::Result<()> {
        self.armed.store(false, Ordering::SeqCst);
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)
    }

    pub(crate) fn dial(&self, host: &str, port: u16) -> io::Result<BlockingTcp> {
        let mut last = None;
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, self.left()?) {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    return Ok(BlockingTcp::new(stream));
                }
                Err(e) => last = Some(e),
            }
        }
        self.left()?;
        Err(last.unwrap_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "host resolves to no address")
        }))
    }

    fn bound<T>(
        &self,
        set_timeout: impl Fn(Option<Duration>) -> io::Result<()>,
        mut call: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            set_timeout(Some(self.left()?))?;
            match call() {
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                    ) => {}
                done => return done,
            }
        }
    }
}

pub(crate) struct DeadlineTcp {
    inner: BlockingTcp,
    deadline: Option<Arc<Deadline>>,
}

impl DeadlineTcp {
    pub(crate) fn new(inner: BlockingTcp, deadline: Option<Arc<Deadline>>) -> Self {
        Self { inner, deadline }
    }
}

fn armed(deadline: &Option<Arc<Deadline>>) -> Option<&Deadline> {
    deadline
        .as_deref()
        .filter(|d| d.armed.load(Ordering::SeqCst))
}

impl ErrorType for DeadlineTcp {
    type Error = io::Error;
}

impl Read for DeadlineTcp {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(deadline) = armed(&self.deadline) else {
            return self.inner.read(buf).await;
        };
        let mut socket = self.inner.get_ref();
        deadline.bound(
            |limit| socket.set_read_timeout(limit),
            || io::Read::read(&mut socket, buf),
        )
    }
}

impl Write for DeadlineTcp {
    async fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(deadline) = armed(&self.deadline) else {
            return self.inner.write(buf).await;
        };
        let mut socket = self.inner.get_ref();
        deadline.bound(
            |limit| socket.set_write_timeout(limit),
            || io::Write::write(&mut socket, buf),
        )
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().await
    }
}

impl ReadCancelSafety for DeadlineTcp {
    fn read_cancel_safe(&self) -> bool {
        self.inner.read_cancel_safe()
    }
}

impl Splittable for DeadlineTcp {
    type ReadHalf = DeadlineTcp;
    type WriteHalf = DeadlineTcp;

    fn split(self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)> {
        let (read, write) = self.inner.split()?;
        Ok((
            Self::new(read, self.deadline.clone()),
            Self::new(write, self.deadline),
        ))
    }
}
