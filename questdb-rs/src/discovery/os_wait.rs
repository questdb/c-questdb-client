/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2025 QuestDB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

//! Event-driven cross-platform socket readiness waits, fail-open TCP keepalives,
//! non-zero timeout rounding, and [`AbortableTcpStream`].

use crate::discovery::abort::{LookupAbortHandle, WakeRegistration};
use crate::error::{Error, ErrorCode, Result};
use crate::ws::nosigpipe::NoSigpipeTcp;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
use std::fmt::{Display, Formatter};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Marker error payload inside `io::Error` (with `ErrorKind::ConnectionAborted`)
/// indicating that an operation stopped because its [`LookupAbortHandle`] tripped.
///
/// Using `ConnectionAborted` instead of `Interrupted` prevents `std::io::Write::write_all`,
/// `Read::read_exact`, and `rustls::Stream` from retrying after cancellation.
#[derive(Debug)]
struct AbortIoError;

impl Display for AbortIoError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("operation aborted")
    }
}

impl std::error::Error for AbortIoError {}

pub(crate) fn abort_io_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, AbortIoError)
}

/// Returns `true` when `err` was produced by an aborted [`AbortableTcpStream`] I/O call.
#[allow(dead_code)]
pub(crate) fn is_abort_io_error(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<AbortIoError>())
        .is_some()
}

/// Rounds `d` upward to whole milliseconds with saturating arithmetic.
///
/// Returns `0` for `Duration::ZERO`, and `>= 1` for every non-zero duration so
/// sub-millisecond remainders never truncate to a busy-spinning `0 ms` wait.
pub(crate) fn ceil_millis(d: Duration) -> u64 {
    if d.is_zero() {
        return 0;
    }
    let whole_ms = d.as_secs().saturating_mul(1_000);
    let sub_ms = u64::from(d.subsec_nanos().div_ceil(1_000_000));
    whole_ms.saturating_add(sub_ms).max(1)
}

/// Clamps [`ceil_millis`] into `0..=i32::MAX` for Unix `poll(2)` timeouts.
#[allow(dead_code)]
pub(crate) fn ceil_millis_i32(d: Duration) -> i32 {
    ceil_millis(d).min(i32::MAX as u64) as i32
}

/// Clamps [`ceil_millis`] into `0..=(u32::MAX - 1)` for Windows `WSAWaitForMultipleEvents`
/// (avoiding `WSA_INFINITE == u32::MAX`).
#[allow(dead_code)]
pub(crate) fn ceil_millis_win32(d: Duration) -> u32 {
    ceil_millis(d).min((u32::MAX - 1) as u64) as u32
}

/// Converts any timeout duration into an explicit `>= 1 ms` `Duration` suitable for
/// `TcpStream::set_read_timeout` / `set_write_timeout` (which reject `Duration::ZERO`).
#[allow(dead_code)]
pub(crate) fn non_zero_socket_timeout(d: Duration) -> Duration {
    Duration::from_millis(ceil_millis(d).max(1))
}

/// Enables TCP keepalives fail-open so restricted containers that reject keepalive
/// `setsockopt` options do not block connectivity.
pub(crate) fn apply_tcp_keepalive_fail_open(tcp: &TcpStream) {
    let sock = SockRef::from(tcp);
    let keepalive = TcpKeepalive::new().with_time(KEEPALIVE_IDLE);
    #[cfg(not(target_os = "openbsd"))]
    let keepalive = keepalive.with_interval(KEEPALIVE_INTERVAL);

    if sock.set_tcp_keepalive(&keepalive).is_err() {
        let _ = sock.set_keepalive(true);
    }
}

/// Socket readiness condition passed to [`AbortWakeSignal::wait_socket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitInterest {
    Readable,
    Writable,
    Connect,
}

/// Outcome of an event-driven readiness wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitOutcome {
    Ready,
    TimedOut,
    Aborted,
}

#[cfg(unix)]
mod platform {
    use super::{WaitInterest, WaitOutcome, ceil_millis_i32};
    use crate::discovery::abort::LookupAbortHandle;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::time::Instant;

    #[cfg(test)]
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) struct PlatformWakeSignal {
        read_fd: OwnedFd,
        write_fd: OwnedFd,
        #[cfg(test)]
        poll_entries: AtomicUsize,
    }

    impl PlatformWakeSignal {
        pub(super) fn new() -> io::Result<Self> {
            let mut fds = [-1 as libc::c_int; 2];

            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
            ))]
            {
                // SAFETY: `fds` is a valid writable 2-element `c_int` array.
                let ret =
                    unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
                if ret != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `pipe2` succeeded and returned two newly opened owned FDs.
                let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
                let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
                Ok(Self {
                    read_fd,
                    write_fd,
                    #[cfg(test)]
                    poll_entries: AtomicUsize::new(0),
                })
            }

            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
            )))]
            {
                // SAFETY: `fds` is a valid writable 2-element `c_int` array.
                let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
                if ret != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Wrap immediately in OwnedFd so any error in `fcntl` closes both ends.
                // SAFETY: `pipe` succeeded and returned two newly opened owned FDs.
                let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
                let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
                set_cloexec_and_nonblock(read_fd.as_raw_fd())?;
                set_cloexec_and_nonblock(write_fd.as_raw_fd())?;
                Ok(Self {
                    read_fd,
                    write_fd,
                    #[cfg(test)]
                    poll_entries: AtomicUsize::new(0),
                })
            }
        }

        pub(super) fn wake(&self) {
            let byte: u8 = 1;
            // SAFETY: `self.write_fd` stays open while any `Arc<PlatformWakeSignal>` lives,
            // and `byte` is a valid 1-byte buffer. Non-blocking write ignores EAGAIN/EINTR
            // because a full pipe already wakes the polling reader.
            let _ = unsafe {
                libc::write(
                    self.write_fd.as_raw_fd(),
                    (&byte as *const u8).cast::<libc::c_void>(),
                    1,
                )
            };
        }

        pub(super) fn wait_raw_fd(
            &self,
            sock_fd: RawFd,
            interest: WaitInterest,
            deadline: Instant,
            abort: &LookupAbortHandle,
        ) -> io::Result<WaitOutcome> {
            let events = match interest {
                WaitInterest::Readable => libc::POLLIN,
                WaitInterest::Writable | WaitInterest::Connect => libc::POLLOUT,
            };

            loop {
                if abort.is_aborted() {
                    return Ok(WaitOutcome::Aborted);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Ok(WaitOutcome::TimedOut);
                }
                let timeout_ms = ceil_millis_i32(rem);
                let mut fds = [
                    libc::pollfd {
                        fd: sock_fd,
                        events,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.read_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];

                #[cfg(test)]
                self.poll_entries.fetch_add(1, Ordering::Release);

                // SAFETY: `fds` points to 2 initialized `pollfd` structs whose FDs remain
                // open for the duration of this call.
                let ret = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };

                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }

                if abort.is_aborted() {
                    return Ok(WaitOutcome::Aborted);
                }

                if ret == 0 {
                    if Instant::now() >= deadline {
                        return Ok(WaitOutcome::TimedOut);
                    }
                    continue;
                }

                if fds[1].revents != 0 {
                    if abort.is_aborted() {
                        return Ok(WaitOutcome::Aborted);
                    }
                    if fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        return Err(io::Error::other("abort wake pipe closed unexpectedly"));
                    }
                    self.drain_wake_pipe();
                    if fds[0].revents == 0 {
                        continue;
                    }
                }

                if fds[0].revents != 0 {
                    return Ok(WaitOutcome::Ready);
                }
            }
        }

        fn drain_wake_pipe(&self) {
            let mut scratch = [0u8; 64];
            loop {
                // SAFETY: `self.read_fd` is open and non-blocking; `scratch` is valid writable memory.
                let n = unsafe {
                    libc::read(
                        self.read_fd.as_raw_fd(),
                        scratch.as_mut_ptr().cast::<libc::c_void>(),
                        scratch.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }

        #[cfg(test)]
        pub(super) fn poll_entries(&self) -> usize {
            self.poll_entries.load(Ordering::Acquire)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    fn set_cloexec_and_nonblock(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fd` is a valid open pipe descriptor owned by caller.
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fd_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is valid and `F_SETFD` accepts a `c_int` flag bitmask.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is valid.
        let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fl_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is valid and `F_SETFL` accepts a `c_int` flag bitmask.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn is_connect_in_progress(err: &io::Error) -> bool {
        err.raw_os_error() == Some(libc::EINPROGRESS) || err.kind() == io::ErrorKind::WouldBlock
    }

    pub(super) fn socket_raw<T: AsRawFd>(s: &T) -> RawFd {
        s.as_raw_fd()
    }
}

#[cfg(windows)]
mod platform {
    use super::{WaitInterest, WaitOutcome, ceil_millis_win32};
    use crate::discovery::abort::LookupAbortHandle;
    use std::io;
    use std::os::windows::io::{AsRawSocket, RawSocket};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Networking::WinSock::{
        FD_CLOSE, FD_CONNECT, FD_READ, FD_WRITE, SOCKET, SOCKET_ERROR, WSA_INVALID_EVENT,
        WSACloseEvent, WSACreateEvent, WSAEVENT, WSAEWOULDBLOCK, WSAEventSelect, WSAGetLastError,
        WSASetEvent, WSAWaitForMultipleEvents,
    };

    #[cfg(test)]
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) struct PlatformWakeSignal {
        event: WSAEVENT,
        #[cfg(test)]
        poll_entries: AtomicUsize,
    }

    impl Drop for PlatformWakeSignal {
        fn drop(&mut self) {
            if self.event != WSA_INVALID_EVENT {
                // SAFETY: `self.event` is owned by `Arc<PlatformWakeSignal>` and closed
                // only when the last reference drops.
                unsafe {
                    let _ = WSACloseEvent(self.event);
                }
            }
        }
    }

    struct WsaEventGuard {
        sock: SOCKET,
        event: WSAEVENT,
    }

    impl WsaEventGuard {
        fn new(sock: SOCKET, network_events: i32) -> io::Result<Self> {
            // SAFETY: `WSACreateEvent` takes no parameters and returns a new event handle or
            // `WSA_INVALID_EVENT` on failure.
            let event = unsafe { WSACreateEvent() };
            if event == WSA_INVALID_EVENT {
                // SAFETY: `WSAGetLastError` reads the thread-local Winsock error code.
                let code = unsafe { WSAGetLastError() };
                return Err(io::Error::from_raw_os_error(code));
            }
            let guard = Self { sock, event };
            // SAFETY: `sock` is an open Winsock SOCKET and `event` is a valid WSAEVENT.
            let ret = unsafe { WSAEventSelect(sock, event, network_events) };
            if ret == SOCKET_ERROR {
                // SAFETY: `WSAGetLastError` reads the thread-local Winsock error code.
                let code = unsafe { WSAGetLastError() };
                return Err(io::Error::from_raw_os_error(code));
            }
            Ok(guard)
        }
    }

    impl Drop for WsaEventGuard {
        fn drop(&mut self) {
            // Disassociate the event before closing it so callers can restore blocking mode
            // via `set_nonblocking(false)` without triggering `WSAEINVAL`.
            // SAFETY: `self.sock` is still open for the lifetime of the wait call and
            // `self.event` is a valid WSAEVENT owned by this guard.
            unsafe {
                let _ = WSAEventSelect(self.sock, WSA_INVALID_EVENT, 0);
                let _ = WSACloseEvent(self.event);
            }
        }
    }

    impl PlatformWakeSignal {
        pub(super) fn new() -> io::Result<Self> {
            // SAFETY: `WSACreateEvent` creates a manual-reset initially non-signaled
            // Win32 event object and returns `WSA_INVALID_EVENT` on failure.
            let event = unsafe { WSACreateEvent() };
            if event == WSA_INVALID_EVENT {
                // SAFETY: `WSAGetLastError` reads the thread-local Winsock error code.
                let code = unsafe { WSAGetLastError() };
                return Err(io::Error::from_raw_os_error(code));
            }
            Ok(Self {
                event,
                #[cfg(test)]
                poll_entries: AtomicUsize::new(0),
            })
        }

        pub(super) fn wake(&self) {
            // SAFETY: `self.event` stays open while any `Arc<PlatformWakeSignal>` lives.
            unsafe {
                let _ = WSASetEvent(self.event);
            }
        }

        pub(super) fn wait_raw_fd(
            &self,
            sock: SOCKET,
            interest: WaitInterest,
            deadline: Instant,
            abort: &LookupAbortHandle,
        ) -> io::Result<WaitOutcome> {
            let flags = match interest {
                WaitInterest::Readable => (FD_READ | FD_CLOSE) as i32,
                WaitInterest::Writable => (FD_WRITE | FD_CLOSE) as i32,
                WaitInterest::Connect => (FD_CONNECT | FD_CLOSE) as i32,
            };

            let wsa_guard = WsaEventGuard::new(sock, flags)?;
            let handles: [HANDLE; 2] = [wsa_guard.event as HANDLE, self.event as HANDLE];

            loop {
                if abort.is_aborted() {
                    return Ok(WaitOutcome::Aborted);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Ok(WaitOutcome::TimedOut);
                }
                let timeout_ms = ceil_millis_win32(rem);

                #[cfg(test)]
                self.poll_entries.fetch_add(1, Ordering::Release);

                // SAFETY: `handles` holds two valid kernel event handles owned for the
                // duration of this wait call.
                let res =
                    unsafe { WSAWaitForMultipleEvents(2, handles.as_ptr(), 0, timeout_ms, 0) };

                if abort.is_aborted() {
                    return Ok(WaitOutcome::Aborted);
                }
                if res == WAIT_OBJECT_0 {
                    return Ok(WaitOutcome::Ready);
                }
                if res == WAIT_OBJECT_0 + 1 {
                    return Ok(WaitOutcome::Aborted);
                }
                if res == WAIT_TIMEOUT {
                    if Instant::now() >= deadline {
                        return Ok(WaitOutcome::TimedOut);
                    }
                    continue;
                }
                if res == WAIT_FAILED {
                    // SAFETY: `WSAGetLastError` reads the thread-local Winsock error code.
                    let code = unsafe { WSAGetLastError() };
                    return Err(io::Error::from_raw_os_error(code));
                }
                return Err(io::Error::other(format!(
                    "WSAWaitForMultipleEvents returned unexpected status {res}"
                )));
            }
        }

        #[cfg(test)]
        pub(super) fn poll_entries(&self) -> usize {
            self.poll_entries.load(Ordering::Acquire)
        }
    }

    pub(super) fn is_connect_in_progress(err: &io::Error) -> bool {
        err.raw_os_error() == Some(WSAEWOULDBLOCK) || err.kind() == io::ErrorKind::WouldBlock
    }

    pub(super) fn socket_raw<T: AsRawSocket>(s: &T) -> SOCKET {
        let raw: RawSocket = s.as_raw_socket();
        raw as SOCKET
    }
}

/// Reusable OS wake signal registered with a [`LookupAbortHandle`].
///
/// Field drop order ensures `_registration` unregisters the callback before `signal`
/// drops, and `Arc<PlatformWakeSignal>` guarantees any concurrent `abort()` invocation
/// cannot touch a closed FD or HANDLE.
pub(crate) struct AbortWakeSignal {
    _registration: WakeRegistration,
    signal: Arc<platform::PlatformWakeSignal>,
}

impl AbortWakeSignal {
    pub(crate) fn new(abort: &LookupAbortHandle) -> io::Result<Self> {
        let signal = Arc::new(platform::PlatformWakeSignal::new()?);
        let signal_for_cb = Arc::clone(&signal);
        let registration = abort.register_wake_callback(Arc::new(move || {
            signal_for_cb.wake();
        }));
        Ok(Self {
            _registration: registration,
            signal,
        })
    }

    pub(crate) fn wait_socket(
        &self,
        tcp: &TcpStream,
        interest: WaitInterest,
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> io::Result<WaitOutcome> {
        self.signal
            .wait_raw_fd(platform::socket_raw(tcp), interest, deadline, abort)
    }

    fn wait_socket2(
        &self,
        sock: &Socket,
        interest: WaitInterest,
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> io::Result<WaitOutcome> {
        self.signal
            .wait_raw_fd(platform::socket_raw(sock), interest, deadline, abort)
    }
}

/// Non-blocking TCP connect bounded by `deadline` and cancellable in `< 50 ms` via `abort`.
///
/// Applies `TCP_NODELAY`, fail-open TCP keepalives, and [`NoSigpipeTcp`] on success.
pub(crate) fn connect_tcp_abortable(
    addr: SocketAddr,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<NoSigpipeTcp> {
    if abort.is_aborted() {
        return Err(Error::new(ErrorCode::Cancelled, "TCP connect aborted"));
    }
    if Instant::now() >= deadline {
        return Err(Error::new(
            ErrorCode::ConnectTimeout,
            format!("TCP connect to {addr} timed out before dial"),
        ));
    }

    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| {
            Error::new(
                ErrorCode::SocketError,
                format!("failed to create TCP socket for {addr}: {e}"),
            )
        })?;
    socket.set_nonblocking(true).map_err(|e| {
        Error::new(
            ErrorCode::SocketError,
            format!("failed to set non-blocking mode for {addr}: {e}"),
        )
    })?;

    match socket.connect(&SockAddr::from(addr)) {
        Ok(()) => {}
        Err(ref e) if platform::is_connect_in_progress(e) => {
            let wake = AbortWakeSignal::new(abort).map_err(|err| {
                Error::new(
                    ErrorCode::SocketError,
                    format!("failed to allocate OS abort wake signal: {err}"),
                )
            })?;
            match wake
                .wait_socket2(&socket, WaitInterest::Connect, deadline, abort)
                .map_err(|err| {
                    Error::new(
                        ErrorCode::SocketError,
                        format!("TCP connect wait for {addr} failed: {err}"),
                    )
                })? {
                WaitOutcome::Aborted => {
                    return Err(Error::new(ErrorCode::Cancelled, "TCP connect aborted"));
                }
                WaitOutcome::TimedOut => {
                    return Err(Error::new(
                        ErrorCode::ConnectTimeout,
                        format!("TCP connect to {addr} timed out"),
                    ));
                }
                WaitOutcome::Ready => {
                    if let Some(so_err) = socket.take_error().map_err(|err| {
                        Error::new(
                            ErrorCode::SocketError,
                            format!("failed reading SO_ERROR for {addr}: {err}"),
                        )
                    })? {
                        let code = if so_err.kind() == io::ErrorKind::TimedOut {
                            ErrorCode::ConnectTimeout
                        } else {
                            ErrorCode::SocketError
                        };
                        return Err(Error::new(
                            code,
                            format!("TCP connect to {addr} failed: {so_err}"),
                        ));
                    }
                    // Verify peer_addr() to guard against spurious readiness where SO_ERROR == 0
                    // before the TCP handshake completes.
                    socket.peer_addr().map_err(|err| {
                        Error::new(
                            ErrorCode::SocketError,
                            format!("TCP connect to {addr} did not establish peer: {err}"),
                        )
                    })?;
                }
            }
        }
        Err(e) => {
            let code = if e.kind() == io::ErrorKind::TimedOut {
                ErrorCode::ConnectTimeout
            } else {
                ErrorCode::SocketError
            };
            return Err(Error::new(
                code,
                format!("TCP connect to {addr} failed: {e}"),
            ));
        }
    }

    let tcp: TcpStream = socket.into();
    tcp.set_nonblocking(false).map_err(|e| {
        Error::new(
            ErrorCode::SocketError,
            format!("failed to restore blocking mode for {addr}: {e}"),
        )
    })?;
    let _ = tcp.set_nodelay(true);
    apply_tcp_keepalive_fail_open(&tcp);

    NoSigpipeTcp::new(tcp).map_err(|e| {
        Error::new(
            ErrorCode::SocketError,
            format!("failed to apply SIGPIPE suppression for {addr}: {e}"),
        )
    })
}

/// Non-blocking `Read`/`Write` adapter wrapping [`NoSigpipeTcp`] for `rustls::Stream`
/// and `ws::handshake::upgrade_strict`.
///
/// Multiplexes socket readiness with `abort` via Unix `poll(2)`+pipe or Windows
/// `WSAEventSelect`+Event (`ceil_millis`) for `< 50 ms` cross-platform abort wakeup,
/// and restores blocking mode via [`Self::into_blocking`] after HTTP 101 completes.
pub(crate) struct AbortableTcpStream<'a> {
    tcp: NoSigpipeTcp,
    deadline: Instant,
    abort: &'a LookupAbortHandle,
    wake: AbortWakeSignal,
}

impl<'a> AbortableTcpStream<'a> {
    #[allow(dead_code)]
    pub(crate) fn new(
        tcp: NoSigpipeTcp,
        deadline: Instant,
        abort: &'a LookupAbortHandle,
    ) -> Result<Self> {
        if abort.is_aborted() {
            return Err(Error::new(ErrorCode::Cancelled, "stream operation aborted"));
        }
        tcp.tcp().set_nonblocking(true).map_err(|e| {
            Error::new(
                ErrorCode::SocketError,
                format!("failed to enable non-blocking socket mode: {e}"),
            )
        })?;
        let wake = match AbortWakeSignal::new(abort) {
            Ok(w) => w,
            Err(e) => {
                let _ = tcp.tcp().set_nonblocking(false);
                return Err(Error::new(
                    ErrorCode::SocketError,
                    format!("failed to initialize abort wake signal: {e}"),
                ));
            }
        };
        Ok(Self {
            tcp,
            deadline,
            abort,
            wake,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn set_phase_deadline(&mut self, phase_deadline: Instant) {
        self.deadline = phase_deadline;
    }

    #[allow(dead_code)]
    pub(crate) fn tcp(&self) -> &TcpStream {
        self.tcp.tcp()
    }

    #[allow(dead_code)]
    pub(crate) fn tcp_mut(&mut self) -> &mut TcpStream {
        self.tcp.tcp_mut()
    }

    #[allow(dead_code)]
    pub(crate) fn wait_readable(&self, deadline: Instant) -> io::Result<WaitOutcome> {
        self.wake
            .wait_socket(self.tcp.tcp(), WaitInterest::Readable, deadline, self.abort)
    }

    #[allow(dead_code)]
    pub(crate) fn into_blocking(self) -> Result<NoSigpipeTcp> {
        let Self { tcp, wake, .. } = self;
        drop(wake);
        tcp.tcp().set_nonblocking(false).map_err(|e| {
            Error::new(
                ErrorCode::SocketError,
                format!("failed to restore blocking socket mode: {e}"),
            )
        })?;
        Ok(tcp)
    }
}

impl Read for AbortableTcpStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.abort.is_aborted() {
                return Err(abort_io_error());
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "socket read deadline exceeded",
                ));
            }
            match self.tcp.read(buf) {
                Ok(n) => return Ok(n),
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    match self.wake.wait_socket(
                        self.tcp.tcp(),
                        WaitInterest::Readable,
                        self.deadline,
                        self.abort,
                    )? {
                        WaitOutcome::Ready => continue,
                        WaitOutcome::TimedOut => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "socket read deadline exceeded",
                            ));
                        }
                        WaitOutcome::Aborted => return Err(abort_io_error()),
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Write for AbortableTcpStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if self.abort.is_aborted() {
                return Err(abort_io_error());
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "socket write deadline exceeded",
                ));
            }
            match self.tcp.write(buf) {
                Ok(n) => return Ok(n),
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    match self.wake.wait_socket(
                        self.tcp.tcp(),
                        WaitInterest::Writable,
                        self.deadline,
                        self.abort,
                    )? {
                        WaitOutcome::Ready => continue,
                        WaitOutcome::TimedOut => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "socket write deadline exceeded",
                            ));
                        }
                        WaitOutcome::Aborted => return Err(abort_io_error()),
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.abort.is_aborted() {
            return Err(abort_io_error());
        }
        self.tcp.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::seam::TestRendezvous;
    use std::net::TcpListener;
    use std::thread;

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        (client, server)
    }

    #[test]
    fn ceil_millis_rounds_non_zero_up_and_saturates() {
        assert_eq!(ceil_millis(Duration::ZERO), 0);
        assert_eq!(ceil_millis(Duration::from_nanos(1)), 1);
        assert_eq!(ceil_millis(Duration::from_micros(500)), 1);
        assert_eq!(ceil_millis(Duration::from_millis(1)), 1);
        assert_eq!(ceil_millis(Duration::from_micros(1_001)), 2);
        assert_eq!(ceil_millis(Duration::from_secs(5)), 5_000);
        assert_eq!(ceil_millis(Duration::MAX), u64::MAX);

        assert_eq!(ceil_millis_i32(Duration::from_nanos(1)), 1);
        assert_eq!(ceil_millis_i32(Duration::MAX), i32::MAX);
        assert_eq!(ceil_millis_win32(Duration::from_nanos(1)), 1);
        assert_eq!(ceil_millis_win32(Duration::MAX), u32::MAX - 1);

        assert_eq!(
            non_zero_socket_timeout(Duration::ZERO),
            Duration::from_millis(1)
        );
        assert_eq!(
            non_zero_socket_timeout(Duration::from_nanos(1)),
            Duration::from_millis(1)
        );
        assert_eq!(
            non_zero_socket_timeout(Duration::from_millis(42)),
            Duration::from_millis(42)
        );
    }

    #[test]
    fn keepalive_and_abortable_stream_round_trip_and_into_blocking() {
        let (client, mut server) = tcp_pair();
        apply_tcp_keepalive_fail_open(&client);

        let abort = LookupAbortHandle::new();
        let mut stream = AbortableTcpStream::new(
            NoSigpipeTcp::new(client).expect("nosigpipe"),
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .expect("abortable stream");

        stream.write_all(b"ping").expect("write");
        let mut server_buf = [0u8; 4];
        server.read_exact(&mut server_buf).expect("server read");
        assert_eq!(&server_buf, b"ping");

        stream.set_phase_deadline(Instant::now() + Duration::from_secs(5));
        server.write_all(b"pong").expect("server write");
        let mut client_buf = [0u8; 4];
        stream.read_exact(&mut client_buf).expect("client read");
        assert_eq!(&client_buf, b"pong");

        let mut blocking = stream.into_blocking().expect("into_blocking");
        server.write_all(b"done").expect("server write 2");
        blocking.read_exact(&mut client_buf).expect("blocking read");
        assert_eq!(&client_buf, b"done");
    }

    #[test]
    fn abortable_stream_read_wakes_promptly_on_abort() {
        let (client, _server_keep_open) = tcp_pair();
        let root = LookupAbortHandle::new();
        let attempt = root.child();
        let attempt_worker = attempt.clone();
        let wake_entered = TestRendezvous::new(2);
        let _wake_guard = wake_entered.abort_guard();
        let wake_entered_worker = Arc::clone(&wake_entered);

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let _worker_guard = wake_entered_worker.abort_guard();
            let mut stream = AbortableTcpStream::new(
                NoSigpipeTcp::new(client).expect("nosigpipe"),
                Instant::now() + Duration::from_secs(10),
                &attempt_worker,
            )
            .expect("abortable stream");
            // Share the Arc<PlatformWakeSignal> poll-entry observer via a probe closure.
            let poll_probe = Arc::clone(&stream.wake.signal);
            tx.send(poll_probe).expect("send probe");
            wake_entered_worker.wait();
            let mut buf = [0u8; 16];
            stream.read(&mut buf)
        });

        let poll_probe = rx.recv().expect("recv probe");
        wake_entered.wait();

        // Wait deterministically until the worker has entered the OS poll/wait loop.
        let wait_limit = Instant::now() + Duration::from_secs(2);
        while poll_probe.poll_entries() == 0 {
            assert!(
                Instant::now() < wait_limit,
                "timed out waiting for worker to enter OS poll wait"
            );
            thread::yield_now();
        }

        let t0 = Instant::now();
        root.abort();
        let res = worker.join().expect("join worker");
        let elapsed = t0.elapsed();

        let err = res.expect_err("read must abort");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(is_abort_io_error(&err));
        assert!(
            elapsed < Duration::from_secs(2),
            "expected event-driven abort wakeup well under 10 s deadline, got {elapsed:?}"
        );
    }

    #[test]
    fn abortable_stream_times_out_at_deadline_and_rejects_pre_aborted() {
        let (client, _server_keep_open) = tcp_pair();
        let abort = LookupAbortHandle::new();
        let mut stream = AbortableTcpStream::new(
            NoSigpipeTcp::new(client).expect("nosigpipe"),
            Instant::now() + Duration::from_millis(25),
            &abort,
        )
        .expect("abortable stream");

        let mut buf = [0u8; 8];
        let err = stream.read(&mut buf).expect_err("must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(!is_abort_io_error(&err));

        // Pre-aborted handle fails immediately in new().
        let aborted = LookupAbortHandle::new();
        aborted.abort();
        let (client2, _server2) = tcp_pair();
        let err = AbortableTcpStream::new(
            NoSigpipeTcp::new(client2).expect("nosigpipe"),
            Instant::now() + Duration::from_secs(5),
            &aborted,
        )
        .err()
        .expect("pre-aborted must fail");
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    #[test]
    fn connect_tcp_abortable_connects_refuses_and_cancels() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let abort = LookupAbortHandle::new();

        let accept_thread = thread::spawn(move || listener.accept().expect("accept"));
        let mut tcp = connect_tcp_abortable(addr, Instant::now() + Duration::from_secs(5), &abort)
            .expect("connect loopback");
        let (mut server, _) = accept_thread.join().expect("join accept");
        tcp.write_all(b"ok").expect("write");
        let mut buf = [0u8; 2];
        server.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"ok");

        // Pre-aborted returns Cancelled immediately.
        let cancelled = LookupAbortHandle::new();
        cancelled.abort();
        let err = connect_tcp_abortable(addr, Instant::now() + Duration::from_secs(5), &cancelled)
            .err()
            .expect("cancelled");
        assert_eq!(err.code(), ErrorCode::Cancelled);

        // Expired deadline returns ConnectTimeout.
        let err = connect_tcp_abortable(addr, Instant::now(), &abort)
            .err()
            .expect("expired deadline");
        assert_eq!(err.code(), ErrorCode::ConnectTimeout);

        // Closed port fails fast with SocketError (allow 10 s for Windows loopback SYN retries).
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed");
        let closed_addr = closed_listener.local_addr().expect("addr");
        drop(closed_listener);
        let err = connect_tcp_abortable(
            closed_addr,
            Instant::now() + Duration::from_secs(10),
            &abort,
        )
        .err()
        .expect("closed port");
        assert_eq!(err.code(), ErrorCode::SocketError);
    }

    fn fill_until_would_block(tcp: &mut TcpStream) {
        let chunk = [0x5Au8; 64 * 1024];
        let mut total_written = 0usize;
        loop {
            match tcp.write(&chunk) {
                Ok(0) => panic!("unexpected zero write while filling loopback send buffer"),
                Ok(n) => {
                    total_written += n;
                    assert!(
                        total_written < 128 * 1024 * 1024,
                        "loopback send buffer did not fill after {total_written} bytes"
                    );
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected error while filling loopback send buffer: {e}"),
            }
        }
    }

    fn tcp_pair_small_buffers() -> (TcpStream, TcpStream) {
        let (client, server) = tcp_pair();
        let _ = SockRef::from(&client).set_send_buffer_size(16 * 1024);
        let _ = SockRef::from(&server).set_recv_buffer_size(16 * 1024);
        (client, server)
    }

    fn write_until_err(stream: &mut AbortableTcpStream, chunk: &[u8]) -> io::Error {
        let mut total_written = 0usize;
        loop {
            match stream.write(chunk) {
                Ok(0) => panic!("unexpected zero write while expecting blocked write error"),
                Ok(n) => {
                    total_written += n;
                    assert!(
                        total_written < 128 * 1024 * 1024,
                        "abortable write did not block after {total_written} bytes"
                    );
                }
                Err(err) => return err,
            }
        }
    }

    #[test]
    fn abortable_stream_write_wait_handles_timeout_abort_and_writable_readiness() {
        // 1. Timeout path under full kernel send buffer (WouldBlock -> WaitInterest::Writable).
        {
            let (client, _server_stalled) = tcp_pair_small_buffers();
            let abort = LookupAbortHandle::new();
            let mut stream = AbortableTcpStream::new(
                NoSigpipeTcp::new(client).expect("nosigpipe"),
                Instant::now() + Duration::from_secs(5),
                &abort,
            )
            .expect("abortable stream");
            fill_until_would_block(stream.tcp_mut());
            stream.set_phase_deadline(Instant::now() + Duration::from_millis(400));

            let err = write_until_err(&mut stream, &[0xABu8; 64 * 1024]);
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(!is_abort_io_error(&err));
            assert!(
                stream.wake.signal.poll_entries() > 0,
                "write timeout must exercise the OS WaitInterest::Writable poll path"
            );
        }

        // 2. Abort path wakes promptly while blocked in WaitInterest::Writable.
        {
            let (client, _server_stalled) = tcp_pair_small_buffers();
            let root = LookupAbortHandle::new();
            let attempt = root.child();
            let attempt_worker = attempt.clone();
            let (tx, rx) = std::sync::mpsc::channel();

            let worker = thread::spawn(move || {
                let mut stream = AbortableTcpStream::new(
                    NoSigpipeTcp::new(client).expect("nosigpipe"),
                    Instant::now() + Duration::from_secs(10),
                    &attempt_worker,
                )
                .expect("abortable stream");
                fill_until_would_block(stream.tcp_mut());
                tx.send(Arc::clone(&stream.wake.signal))
                    .expect("send poll probe");
                write_until_err(&mut stream, &[0xABu8; 64 * 1024])
            });

            let poll_probe = rx.recv().expect("recv poll probe");
            let wait_limit = Instant::now() + Duration::from_secs(2);
            while poll_probe.poll_entries() == 0 {
                assert!(
                    Instant::now() < wait_limit,
                    "timed out waiting for write worker to enter OS poll wait"
                );
                thread::yield_now();
            }

            let t0 = Instant::now();
            root.abort();
            let err = worker.join().expect("join write worker");
            let elapsed = t0.elapsed();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(is_abort_io_error(&err));
            assert!(
                elapsed < Duration::from_secs(2),
                "expected event-driven write abort wakeup well under 10 s deadline, got {elapsed:?}"
            );
        }

        // 3. Writability wakeup path: draining peer frees TCP window and unblocks write().
        {
            let (client, mut server) = tcp_pair_small_buffers();
            let abort = LookupAbortHandle::new();
            let abort_worker = abort.clone();
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done_worker = Arc::clone(&done);
            let (tx, rx) = std::sync::mpsc::channel();

            let worker = thread::spawn(move || {
                let mut stream = AbortableTcpStream::new(
                    NoSigpipeTcp::new(client).expect("nosigpipe"),
                    Instant::now() + Duration::from_secs(5),
                    &abort_worker,
                )
                .expect("abortable stream");
                fill_until_would_block(stream.tcp_mut());
                tx.send(Arc::clone(&stream.wake.signal))
                    .expect("send poll probe");
                let mut total_written = 0usize;
                let res = loop {
                    match stream.write(&[0xCDu8; 64 * 1024]) {
                        Ok(n) if stream.wake.signal.poll_entries() > 0 => break Ok(n),
                        Ok(0) => panic!("unexpected zero write before entering OS poll wait"),
                        Ok(n) => {
                            total_written += n;
                            assert!(
                                total_written < 128 * 1024 * 1024,
                                "write did not enter WaitInterest::Writable after {total_written} bytes"
                            );
                        }
                        Err(e) => break Err(e),
                    }
                };
                done_worker.store(true, std::sync::atomic::Ordering::Release);
                res
            });

            let poll_probe = rx.recv().expect("recv poll probe");
            let wait_limit = Instant::now() + Duration::from_secs(2);
            while poll_probe.poll_entries() == 0 {
                assert!(
                    Instant::now() < wait_limit,
                    "timed out waiting for write worker to enter WaitInterest::Writable"
                );
                thread::yield_now();
            }

            server
                .set_read_timeout(Some(Duration::from_millis(100)))
                .expect("set peer read timeout");
            let mut drain_buf = [0u8; 64 * 1024];
            let drain_deadline = Instant::now() + Duration::from_secs(5);
            while !done.load(std::sync::atomic::Ordering::Acquire) {
                assert!(
                    Instant::now() < drain_deadline,
                    "timed out waiting for blocked write to wake after peer drain"
                );
                match server.read(&mut drain_buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(ref e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut
                            || e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => panic!("unexpected peer drain error: {e}"),
                }
            }

            let written = worker
                .join()
                .expect("join write worker")
                .expect("write must succeed once peer drains buffer");
            assert!(written > 0);
            assert!(poll_probe.poll_entries() > 0);
        }
    }
}
