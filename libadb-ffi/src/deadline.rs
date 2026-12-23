use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Instant;

use embedded_io::ErrorType;
use embedded_io_async::{Read, Write};
use libadb::transport::tcp::BlockingTcp;
use libadb::transport::{ReadCancelSafety, Splittable};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::Errno;

/// The longest single wait: some systems count one in an `i32` of
/// milliseconds, which `timeout_ms` can exceed.
const LONGEST_WAIT: Duration = Duration::from_secs(60 * 60);

/// The least one of several addresses gets to answer in, time allowing:
/// room for a lost SYN to be sent again.
const LEAST_SHARE: Duration = Duration::from_secs(2);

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
            return Err(self.expire());
        }
        Ok(left)
    }

    fn expire(&self) -> io::Error {
        self.expired.store(true, Ordering::SeqCst);
        io::Error::new(ErrorKind::TimedOut, "deadline passed")
    }

    pub(crate) fn lift(&self, socket: &TcpStream) -> io::Result<()> {
        self.left()?;
        self.armed.store(false, Ordering::SeqCst);
        socket.set_nonblocking(false)
    }

    pub(crate) fn dial(&self, host: &str, port: u16) -> io::Result<BlockingTcp> {
        let resolved = (host, port).to_socket_addrs();
        self.left()?;
        let addrs: Vec<_> = resolved?.collect();
        let stream = self.dial_each(&addrs, TcpStream::connect_timeout)?;
        stream.set_nodelay(true)?;
        Ok(BlockingTcp::new(stream))
    }

    fn dial_each<S>(
        &self,
        addrs: &[SocketAddr],
        mut connect: impl FnMut(&SocketAddr, Duration) -> io::Result<S>,
    ) -> io::Result<S> {
        let mut last = None;
        for (still, addr) in (1..=addrs.len() as u32).rev().zip(addrs) {
            let left = self.left()?;
            let share = (left / still).max(LEAST_SHARE).min(left);
            match connect(addr, share) {
                Ok(stream) => return Ok(stream),
                // Windows can end this wait a little early.
                Err(e) if share == left && ran_out(&e) => return Err(self.expire()),
                Err(e) => last = Some(e),
            }
        }
        self.left()?;
        Err(last.unwrap_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "host resolves to no address")
        }))
    }

    /// Not a socket timeout: macOS starts one over when a signal lands,
    /// and refuses to set one once the peer has reset the connection.
    fn bound<T>(
        &self,
        socket: &TcpStream,
        ready: PollFlags,
        mut call: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let left = self.left()?;
            match call() {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => wait(socket, ready, left)?,
                done => return done,
            }
        }
    }
}

/// Whether `connect_timeout` ran into the limit it was given. A system
/// that gave up on the connection says `TimedOut` too, with a code.
fn ran_out(e: &io::Error) -> bool {
    e.kind() == ErrorKind::TimedOut && e.raw_os_error().is_none()
}

fn wait(socket: &TcpStream, ready: PollFlags, limit: Duration) -> io::Result<()> {
    let limit = Timespec::try_from(limit.min(LONGEST_WAIT)).map_err(io::Error::other)?;
    match poll(&mut [PollFd::new(socket, ready)], Some(&limit)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(crate) struct DeadlineTcp {
    inner: BlockingTcp,
    deadline: Option<Arc<Deadline>>,
}

impl DeadlineTcp {
    pub(crate) fn new(inner: BlockingTcp, deadline: Option<Arc<Deadline>>) -> io::Result<Self> {
        if deadline.is_some() {
            inner.get_ref().set_nonblocking(true)?;
        }
        Ok(Self { inner, deadline })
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
        deadline.bound(self.inner.get_ref(), PollFlags::IN, || {
            io::Read::read(&mut socket, buf)
        })
    }
}

impl Write for DeadlineTcp {
    async fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(deadline) = armed(&self.deadline) else {
            return self.inner.write(buf).await;
        };
        let mut socket = self.inner.get_ref();
        deadline.bound(self.inner.get_ref(), PollFlags::OUT, || {
            io::Write::write(&mut socket, buf)
        })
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
            Self {
                inner: read,
                deadline: self.deadline.clone(),
            },
            Self {
                inner: write,
                deadline: self.deadline,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_on::block_on;
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::thread;

    /// The host's socket and the device's end of it.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (device, _) = listener.accept().unwrap();
        (host, device)
    }

    fn after(limit: Duration) -> Arc<Deadline> {
        Deadline::after_ms(limit.as_millis() as u32).unwrap()
    }

    fn under(deadline: &Arc<Deadline>, host: TcpStream) -> DeadlineTcp {
        DeadlineTcp::new(BlockingTcp::new(host), Some(Arc::clone(deadline))).unwrap()
    }

    /// Go away with a reset, not a FIN: closing over bytes nobody read
    /// is what sends one.
    fn reset(host: &mut TcpStream, device: TcpStream) {
        host.write_all(b"unread").unwrap();
        device.peek(&mut [0u8; 1]).unwrap();
        drop(device);
        thread::sleep(Duration::from_millis(50));
    }

    #[test]
    #[cfg_attr(windows, ignore = "Winsock drops unread data on a reset")]
    fn what_came_before_a_reset_is_still_read() {
        // macOS refuses to set an option on a socket that was reset.
        let (mut host, mut device) = connected();
        device.write_all(b"last").unwrap();
        reset(&mut host, device);
        let mut tcp = under(&after(Duration::from_secs(60)), host);

        let mut buf = [0u8; 8];
        let read = block_on(tcp.read(&mut buf));

        assert_eq!(&buf[..read.unwrap()], b"last");
    }

    #[test]
    fn a_deadline_is_lifted_off_a_socket_that_was_reset() {
        let (mut host, device) = connected();
        reset(&mut host, device);

        after(Duration::from_secs(60)).lift(&host).unwrap();
    }

    #[test]
    fn a_connection_the_system_gave_up_on_is_its_own_failure() {
        // ETIMEDOUT is the kernel's word on the connection, and comes
        // once: asked again, the socket answers as a closed one.
        let (host, _device) = connected();
        let mut answers = [
            Err(io::Error::new(ErrorKind::TimedOut, "from the kernel")),
            Ok(0),
        ]
        .into_iter();

        let read =
            after(Duration::from_secs(60)).bound(&host, PollFlags::IN, || answers.next().unwrap());

        assert_eq!(read.unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    mod under_signals {
        use super::*;
        use std::sync::{mpsc, Once};

        /// Nothing else in the test binary touches this one.
        const SIGNAL: libc::c_int = libc::SIGUSR2;

        extern "C" fn does_nothing(_signal: libc::c_int) {}

        /// As `signal()` installs one on macOS and Linux: with
        /// `SA_RESTART`, under which macOS starts an interrupted read
        /// over, socket timeout included.
        fn install_handler() {
            static ONCE: Once = Once::new();
            ONCE.call_once(|| {
                // SAFETY: zeroed is a valid `sigaction`, and the handler
                // does nothing, which is async-signal-safe.
                unsafe {
                    let mut action: libc::sigaction = core::mem::zeroed();
                    action.sa_sigaction = does_nothing as extern "C" fn(libc::c_int) as usize;
                    action.sa_flags = libc::SA_RESTART;
                    assert_eq!(libc::sigemptyset(&mut action.sa_mask), 0);
                    assert_eq!(libc::sigaction(SIGNAL, &action, core::ptr::null_mut()), 0);
                }
            });
        }

        /// Run `call` on a thread that is signalled every 50 ms, well
        /// inside the deadline `call` is under, until it returns.
        fn signalled<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> T {
            install_handler();
            let (tx, rx) = mpsc::channel();
            let calling = thread::spawn(move || {
                // SAFETY: `pthread_self` has no preconditions.
                tx.send(unsafe { libc::pthread_self() }).unwrap();
                call()
            });
            let thread = rx.recv().unwrap();
            let started = Instant::now();
            while !calling.is_finished() {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "the signals kept the deadline from ending the call"
                );
                // SAFETY: the thread is not joined yet, so its id is valid.
                unsafe { libc::pthread_kill(thread, SIGNAL) };
                thread::sleep(Duration::from_millis(50));
            }
            calling.join().unwrap()
        }

        #[test]
        fn a_signal_on_repeat_does_not_push_a_read_past_the_deadline() {
            let (host, _device) = connected();

            let read = signalled(move || {
                let mut tcp = under(&after(Duration::from_millis(300)), host);
                block_on(tcp.read(&mut [0u8; 8]))
            });

            assert_eq!(read.unwrap_err().kind(), ErrorKind::TimedOut);
        }

        #[test]
        fn a_signal_on_repeat_does_not_push_a_write_past_the_deadline() {
            let (host, _device) = connected();

            let written = signalled(move || {
                let mut tcp = under(&after(Duration::from_millis(300)), host);
                let chunk = [0u8; 64 * 1024];
                loop {
                    if let Err(e) = block_on(tcp.write(&chunk)) {
                        break e;
                    }
                }
            });

            assert_eq!(written.kind(), ErrorKind::TimedOut);
        }
    }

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
        let (host, _device) = connected();
        let deadline = after(Duration::from_secs(60));
        let mut tcp = under(&deadline, host);

        deadline.lift(tcp.inner.get_ref()).unwrap();

        assert!(!deadline.expired());
        // The socket waits again: this read ends at a timeout of its
        // own, and would end at once on one left non-blocking.
        let timeout = Duration::from_millis(100);
        let socket = tcp.inner.get_ref();
        socket.set_read_timeout(Some(timeout)).unwrap();
        let started = Instant::now();
        block_on(tcp.read(&mut [0u8; 8])).unwrap_err();
        assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());
    }

    #[test]
    fn bytes_that_are_waiting_do_not_carry_a_read_past_the_deadline() {
        // A peer that never stops sending would hold the call for good.
        let (host, mut device) = connected();
        device.write_all(b"more").unwrap();
        host.peek(&mut [0u8; 1]).unwrap();
        let deadline = passed();
        let mut tcp = under(&deadline, host);

        let read = block_on(tcp.read(&mut [0u8; 8]));

        assert_eq!(read.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(deadline.expired());
    }

    fn addresses(count: u16) -> Vec<SocketAddr> {
        (1..=count)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect()
    }

    /// What `connect_timeout` says when its own limit runs out: no
    /// system error behind it.
    fn no_answer() -> io::Error {
        io::Error::new(ErrorKind::TimedOut, "connection timed out")
    }

    #[test]
    fn an_address_that_stays_silent_leaves_time_for_the_next() {
        let deadline = after(Duration::from_secs(60));
        let mut limits = Vec::new();

        let reached = deadline.dial_each(&addresses(3), |addr, limit| {
            limits.push(limit.as_secs_f32().round() as u32);
            match addr.port() {
                3 => Ok(addr.port()),
                _ => Err(no_answer()),
            }
        });

        assert_eq!(reached.unwrap(), 3);
        // Nobody waits here, so each finds the whole minute to share.
        assert_eq!(limits, [20, 30, 60]);
        assert!(!deadline.expired());
    }

    #[test]
    fn a_short_deadline_is_not_split_too_thin_to_connect_in() {
        let mut limits = Vec::new();

        let _ = after(Duration::from_secs(3)).dial_each(&addresses(3), |_, limit| {
            limits.push(limit.as_secs_f32().round() as u32);
            Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
        });

        assert_eq!(limits, [2, 2, 3]);
    }

    #[test]
    fn a_wait_for_the_last_address_that_ends_early_is_the_deadline() {
        // On Windows `connect_timeout` waits once and can come back a
        // few milliseconds short.
        let deadline = after(Duration::from_secs(60));

        let reached = deadline.dial_each(&addresses(2), |_, _| Err::<(), _>(no_answer()));

        assert_eq!(reached.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(deadline.expired());
    }

    #[test]
    fn a_connect_the_system_gave_up_on_is_not_the_deadline() {
        let deadline = after(Duration::from_secs(60));

        let reached = deadline.dial_each(&addresses(1), |_, _| {
            Err::<(), _>(io::Error::from_raw_os_error(ETIMEDOUT))
        });

        assert_eq!(reached.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(!deadline.expired());
    }

    #[cfg(unix)]
    const ETIMEDOUT: i32 = libc::ETIMEDOUT;
    #[cfg(windows)]
    const ETIMEDOUT: i32 = 10060;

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
