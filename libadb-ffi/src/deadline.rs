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
        self.left()?;
        self.armed.store(false, Ordering::SeqCst);
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)
    }

    pub(crate) fn dial(&self, host: &str, port: u16) -> io::Result<BlockingTcp> {
        let resolved = (host, port).to_socket_addrs();
        self.left()?;
        let mut last = None;
        for addr in resolved? {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn passed() -> Arc<Deadline> {
        let deadline = Deadline::after_ms(1).unwrap();
        thread::sleep(Duration::from_millis(5));
        deadline
    }

    #[test]
    fn a_deadline_that_passed_is_not_lifted() {
        // The last read can land just inside the deadline and the work
        // after it just outside: no handle may come of that.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let deadline = passed();

        let lifted = deadline.lift(&socket);

        assert_eq!(lifted.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(deadline.expired());
    }

    #[test]
    fn a_deadline_with_time_left_is_lifted() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let deadline = Deadline::after_ms(60_000).unwrap();

        deadline.lift(&socket).unwrap();

        assert!(!deadline.expired());
        assert_eq!(socket.read_timeout().unwrap(), None);
    }

    // A NUL in the host fails resolution at once, with no resolver to
    // wait for, so the only clock in these two is the deadline's.
    const UNRESOLVABLE: &str = "\0";

    #[test]
    fn a_resolution_that_fails_past_the_deadline_is_a_timeout() {
        let deadline = passed();

        let dialled = deadline.dial(UNRESOLVABLE, 5555);

        assert_eq!(dialled.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(deadline.expired());
    }

    #[test]
    fn a_resolution_that_fails_inside_the_deadline_is_its_own_failure() {
        let deadline = Deadline::after_ms(60_000).unwrap();

        let dialled = deadline.dial(UNRESOLVABLE, 5555);

        assert_ne!(dialled.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(!deadline.expired());
    }
}
