use crate::lock_file::OwnedFileLock;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::ffi::{CString, OsString};
use std::fmt;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const DEFAULT_LOCK_PATH: &str = "/tmp/carrick-host-lease.lock";
/// A contended machine may be running a full acceptance gate. Failure, never skip.
pub const HOST_LEASE_WAIT_LIMIT: Duration = Duration::from_secs(60 * 60);
const INHERITED_SOCKET: &str = "CARRICK_HOST_LEASE_SOCKET";
// High nibble identifies Carrick leases; low nibble is the wire version.
const LEASE_PROTOCOL: u8 = 0xc1;
// Reap abandoned connections; admission never waits for another client to read.
const CONNECTION_LIVENESS_LIMIT: Duration = Duration::from_secs(10);
const VALIDATION_LIMIT: Duration = Duration::from_secs(5);

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostLeaseMode {
    Carrick,
    Docker,
    Gate,
}

impl fmt::Display for HostLeaseMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Carrick => write!(f, "carrick"),
            Self::Docker => write!(f, "docker"),
            Self::Gate => write!(f, "gate"),
        }
    }
}

#[derive(Debug, Error)]
pub enum HostLeaseError {
    #[error("I/O error on host lease at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to spawn child process '{cmd}': {source}")]
    Spawn {
        cmd: String,
        #[source]
        source: io::Error,
    },
    #[error("child process error: {0}")]
    ChildWait(#[source] io::Error),
    #[error("host-lease cleanup incomplete during {operation}: {source}; run failed")]
    Cleanup {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("no command specified to run under host-lease")]
    EmptyCommand,
    /// A lock path that isn't a plain regular file (a planted symlink, a FIFO, a
    /// directory): refused, never followed or widened (#2375 review).
    #[error("host-lease: refusing lock file '{path}': {reason}")]
    UnsafeLockFile { path: PathBuf, reason: &'static str },
    #[error(
        "host-lease: failed waiting for {mode} at '{path}' after {limit:?} (HOST_LEASE_WAIT_LIMIT or {WAIT_LIMIT_ENV}); no command was run"
    )]
    Timeout {
        path: PathBuf,
        mode: HostLeaseMode,
        limit: Duration,
    },
    #[error("invalid inherited host lease: {0}")]
    Inherited(String),
    #[error("host load check failed: {0}")]
    Load(#[from] crate::host_load::HostLoadError),
    /// A malformed or out-of-range `CARRICK_HOST_LEASE_WAIT_SECS`: refused,
    /// never silently replaced by the default (#2403).
    #[error(
        "host-lease: {WAIT_LIMIT_ENV}={value:?} is not a whole number of seconds in 1..={max}; no command was run"
    )]
    InvalidWaitLimit { value: String, max: u64 },
}

/// Overrides [`HOST_LEASE_WAIT_LIMIT`] for one lease runner. A merge group's
/// macOS jobs set it above their own Signed gate's guest phase, which holds
/// the exclusive `gate` lease for 40-80 min on the same Mac (#2403).
pub const WAIT_LIMIT_ENV: &str = "CARRICK_HOST_LEASE_WAIT_SECS";
/// The longest wait a caller may ask for: past this a holder is wedged, not busy.
pub const MAX_WAIT_LIMIT_SECS: u64 = 6 * 60 * 60;

/// The lease wait limit: [`HOST_LEASE_WAIT_LIMIT`], or [`WAIT_LIMIT_ENV`]'s value.
fn wait_limit(value: Option<&std::ffi::OsStr>) -> Result<Duration, HostLeaseError> {
    // Unset or empty (a workflow expression's "no override") keeps the default.
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(HOST_LEASE_WAIT_LIMIT);
    };
    let invalid = || HostLeaseError::InvalidWaitLimit {
        value: value.to_string_lossy().into_owned(),
        max: MAX_WAIT_LIMIT_SECS,
    };
    let secs: u64 = value
        .to_str()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if secs == 0 || secs > MAX_WAIT_LIMIT_SECS {
        return Err(invalid());
    }
    Ok(Duration::from_secs(secs))
}

fn env_wait_limit() -> Result<Duration, HostLeaseError> {
    wait_limit(std::env::var_os(WAIT_LIMIT_ENV).as_deref())
}

pub struct HostLease {
    // Commands never own this holder. macOS supervisor/guardian custody
    // retains the shared description across either custodian's death.
    _holder: Option<LeaseHolder>,
    _scope: Option<OwnedFd>,
    socket: PathBuf,
    path: PathBuf,
    mode: HostLeaseMode,
    /// This thread's count of direct shared leases on this lock file (#2378 review).
    _shared: Option<SharedHold>,
    /// A lease stays on the thread that acquired it: the shared re-entry count
    /// is per thread, so a lease that moved threads would leave that count
    /// behind (#2378 review P0). Nested leases cross processes by the socket.
    _thread_bound: std::marker::PhantomData<*const ()>,
}

thread_local! {
    /// Direct shared leases each thread holds, by lock path. A thread that already
    /// holds one passes the turnstile for its next shared request: queueing it
    /// behind a writer that waits for this thread's own first lease would
    /// deadlock (#2378 review). Threads of one process are still separate holders.
    static HELD_SHARED: std::cell::RefCell<std::collections::HashMap<(u64, u64), std::sync::Arc<std::sync::atomic::AtomicUsize>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// One direct shared lease counted for the thread that acquired it.
struct SharedHold(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl SharedHold {
    /// The count for the lock file `fd` is open on: keyed by file identity,
    /// not path, so two spellings of one lock (`/tmp` and `/private/tmp`, a
    /// relative path) are the same holder (#2378 review P0).
    fn count(fd: &OwnedFd) -> io::Result<std::sync::Arc<std::sync::atomic::AtomicUsize>> {
        // SAFETY: an all-zero stat is a valid out-buffer for fstat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open and st is a valid out-pointer.
        if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let key = (st.st_dev as u64, st.st_ino as u64);
        Ok(HELD_SHARED
            .with(|held| std::sync::Arc::clone(held.borrow_mut().entry(key).or_default())))
    }
}
impl Drop for SharedHold {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The turnstile held LOCK_EX by a queued exclusive request: unlocked on every
/// exit (grant, timeout, error, panic). LOCK_UN releases the description even
/// when a fork has copied the fd before its exec, where a bare close would not
/// (#2378 review).
struct TurnstileHold<'a>(&'a OwnedFd, bool);
impl Drop for TurnstileHold<'_> {
    fn drop(&mut self) {
        if self.1 {
            // SAFETY: the fd is open for the guard's lifetime.
            unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LeaseIdentity {
    dev: u64,
    ino: u64,
    mode: HostLeaseMode,
    scope: Option<ScopeIdentity>,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ScopeIdentity {
    dev: u64,
    ino: u64,
}

// Send only a scope writer, never the flock description. The aligned control
// storage holds one SCM_RIGHTS record; UnixStream supplies SIGPIPE protection.
fn send_scope_reply(
    mut stream: &UnixStream,
    bytes: &[u8],
    scope: Option<&OwnedFd>,
) -> io::Result<()> {
    let mut control = [0usize; 8];
    let mut vector = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: all pointers below refer to live, aligned storage for this call.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        if let Some(scope) = scope {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as _) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as _) as _;
            libc::CMSG_DATA(header)
                .cast::<libc::c_int>()
                .write_unaligned(scope.as_raw_fd());
        }
        loop {
            let sent = libc::sendmsg(stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL);
            if sent >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break sent;
            }
        }
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    stream.write_all(&bytes[sent as usize..])
}

fn receive_scope_reply(
    stream: &UnixStream,
    bytes: &mut [u8],
    scopes: &mut Vec<OwnedFd>,
) -> io::Result<usize> {
    let mut control = [0usize; 8];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: the kernel writes bounded data and aligned ancillary records.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MSG_DONTWAIT;
        let count = libc::recvmsg(stream.as_raw_fd(), &mut message, flags);
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let length = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for offset in 0..length / std::mem::size_of::<libc::c_int>() {
                    let fd = libc::CMSG_DATA(header)
                        .cast::<libc::c_int>()
                        .add(offset)
                        .read_unaligned();
                    scopes.push(OwnedFd::from_raw_fd(fd));
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        // Own every received fd before rejecting malformed/truncated input.
        if message.msg_flags & libc::MSG_CTRUNC != 0 || scopes.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lease scope descriptors",
            ));
        }
        for scope in scopes.iter() {
            if libc::fcntl(scope.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(count as usize)
    }
}

fn lease_request(
    socket: &Path,
    delegate: Option<libc::uid_t>,
) -> io::Result<(LeaseIdentity, Option<OwnedFd>)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut stream = UnixStream::connect(socket)?;
    let metadata = std::fs::symlink_metadata(socket)?;
    if !metadata.file_type().is_socket()
        || carrick_portable::peer_credentials(stream.as_raw_fd())?.uid != metadata.uid()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lease server identity mismatch",
        ));
    }
    let mut request = [LEASE_PROTOCOL, 0, 0, 0, 0, 0];
    if let Some(uid) = delegate {
        request[1] = 1;
        request[2..].copy_from_slice(&uid.to_le_bytes());
    }
    stream.write_all(&request)?;
    read_validation_identity(stream)
}

fn serve_lease_request(
    mut stream: &UnixStream,
    owner: libc::uid_t,
    allowed: &Mutex<std::collections::BTreeSet<libc::uid_t>>,
    identity: &[u8],
    scope: Option<&OwnedFd>,
) -> io::Result<()> {
    let uid = carrick_portable::peer_credentials(stream.as_raw_fd())?.uid;
    if uid != owner
        && !allowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&uid)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lease client uid not admitted",
        ));
    }
    stream.set_write_timeout(Some(VALIDATION_LIMIT))?;
    let mut request = [0; 5];
    let deadline = Instant::now() + CONNECTION_LIVENESS_LIMIT;
    let mut header = [0];
    read_lease_request(stream, &mut header, deadline)?;
    if header[0] != LEASE_PROTOCOL {
        // An explicit rejection also gives newer clients a recognizable error.
        stream.write_all(&[0])?;
        return Err(protocol_mismatch());
    }
    read_lease_request(stream, &mut request, deadline)?;
    match request[0] {
        0 if request[1..] == [0; 4] => {}
        1 if uid == owner => {
            allowed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(libc::uid_t::from_le_bytes(
                    request[1..].try_into().map_err(io::Error::other)?,
                ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lease delegation requires its owner",
            ));
        }
    }
    send_scope_reply(stream, identity, scope)
}

fn protocol_mismatch() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "lease protocol mismatch; restart the outer lease runner",
    )
}

fn read_lease_request(
    mut stream: &UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    use std::io::Read;
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "lease request expired"))?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete lease request",
                ));
            }
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl ScopeIdentity {
    pub(crate) fn writer(fd: &OwnedFd) -> io::Result<Self> {
        // SAFETY: the caller owns this scope descriptor; verify its direction.
        let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if stat.st_mode & libc::S_IFMT != libc::S_IFIFO || flags & libc::O_ACCMODE != libc::O_WRONLY
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "lease scope is not a pipe writer",
            ));
        }
        Ok(Self {
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
        })
    }
}

struct LeaseHolder {
    _custody: OwnedFileLock,
    directory: tempfile::TempDir,
    stopping: Arc<AtomicBool>,
    active: Arc<Mutex<std::collections::BTreeMap<libc::c_int, UnixStream>>>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl LeaseHolder {
    fn close_admission(&mut self) {
        if self.server.is_none() {
            return;
        }
        self.stopping.store(true, Ordering::Release);
        for stream in self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
        {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        // Wake blocking accept; joining drops the server-owned scope writer.
        let _ = UnixStream::connect(self.directory.path().join("lease.sock"));
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
        // Direct guards unlock here; supervised macOS custody releases only
        // when the supervisor and guardian have both closed their copies.
        // Unrelated fork copies cannot extend this lease; clients never own it.
    }
}

impl Drop for LeaseHolder {
    fn drop(&mut self) {
        self.close_admission();
    }
}

fn read_validation_identity(stream: UnixStream) -> io::Result<(LeaseIdentity, Option<OwnedFd>)> {
    read_validation_identity_until(&stream, Instant::now() + VALIDATION_LIMIT)
}

fn read_validation_identity_until(
    stream: &UnixStream,
    deadline: Instant,
) -> io::Result<(LeaseIdentity, Option<OwnedFd>)> {
    // Darwin rejects setsockopt after the peer has closed, even with a complete
    // reply queued. Bound reads without changing socket options. One deadline
    // covers the entire reply, including EOF; partial progress cannot extend it.
    let mut bytes = [0; 4097];
    let mut length = 0;
    let mut scopes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "lease validation expired"))?;
        let mut event = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one owned, live socket descriptor, bounded by the deadline.
        let ready = unsafe {
            libc::poll(
                &mut event,
                1,
                remaining.as_millis().max(1).min(i32::MAX as u128) as i32,
            )
        };
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "lease validation expired",
            ));
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if event.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // HUP/ERR may accompany readable final bytes. Receive before deciding
        // whether EOF completes the identity; never discard a queued reply.
        // SAFETY: the live socket and writable buffer tail are valid. Per-call
        // nonblocking I/O prevents a readiness race from blocking past deadline.
        let count = match receive_scope_reply(stream, &mut bytes[length..], &mut scopes) {
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) if length == 0 && error.kind() == io::ErrorKind::ConnectionReset => {
                return Err(protocol_mismatch());
            }
            Err(error) => return Err(error),
        };
        if length == 0 && (count == 0 || bytes[0] != LEASE_PROTOCOL) {
            return Err(protocol_mismatch());
        }
        if count == 0 {
            return Ok((serde_json::from_slice(&bytes[1..length])?, scopes.pop()));
        }
        length += count;
        if length == bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lease validation reply exceeds 4096 bytes",
            ));
        }
    }
}

/// The lock file's sibling that orders exclusive requests ahead of new shared ones (#2375).
fn turnstile_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".turnstile");
    PathBuf::from(name)
}

/// Open (creating 0666) a host lock file; inherit only explicitly.
fn open_lock_file(path: &Path) -> Result<OwnedFd, HostLeaseError> {
    let path_str = path.to_str().ok_or_else(|| HostLeaseError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8"),
    })?;
    let c_path = CString::new(path_str).map_err(|e| HostLeaseError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, e),
    })?;

    // Open or create the lock file with mode 0666; inherit only explicitly. The
    // lock and its turnstile live in a shared /tmp on multi-account Macs, so
    // never follow a symlink, never take a controlling terminal, and accept only
    // a regular file (#2375 review).
    // SAFETY: c_path is a valid null-terminated C string.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY,
            0o666,
        )
    };
    if fd < 0 {
        let source = io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::ELOOP) {
            return Err(HostLeaseError::UnsafeLockFile {
                path: path.to_path_buf(),
                reason: "it is a symbolic link",
            });
        }
        return Err(HostLeaseError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    // SAFETY: uniquely owned CLOEXEC descriptor, including error paths.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: an all-zero stat is a valid out-buffer for fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open and st is a valid out-pointer.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(HostLeaseError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(HostLeaseError::UnsafeLockFile {
            path: path.to_path_buf(),
            reason: "it is not a regular file",
        });
    }
    // Widen to 0666 (other accounts must share the lock) only a file this
    // account owns, i.e. one it created under a restrictive umask; never
    // someone else's.
    // SAFETY: geteuid has no preconditions.
    if st.st_uid == unsafe { libc::geteuid() } {
        // SAFETY: fd is an open file descriptor.
        unsafe {
            libc::fchmod(fd.as_raw_fd(), 0o666);
        }
    }
    Ok(fd)
}

impl HostLease {
    /// Claim an idle host directly, without waiting or inherited admission.
    pub fn try_exclusive(path: &Path) -> Result<Option<Self>, HostLeaseError> {
        match Self::acquire_path_with_wait(path, HostLeaseMode::Gate, Duration::ZERO, None, |_| {
            Ok(false)
        }) {
            Ok(lease) => Ok(Some(lease)),
            Err(HostLeaseError::Timeout { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn acquire(mode: HostLeaseMode) -> Result<Self, HostLeaseError> {
        let path = std::env::var_os("CARRICK_HOST_LEASE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_LOCK_PATH));
        if let Some(socket) = std::env::var_os(INHERITED_SOCKET) {
            return Self::inherit(&path, mode, Path::new(&socket));
        }
        if std::env::var_os("CARRICK_HOST_LEASE_FD").is_some() {
            return Err(HostLeaseError::Inherited(
                "obsolete fd handoff; restart the outer lease runner".into(),
            ));
        }
        Self::acquire_path_with_wait(&path, mode, env_wait_limit()?, None, |duration| {
            std::thread::sleep(duration);
            Ok(false)
        })
    }

    pub fn acquire_path(path: &Path, mode: HostLeaseMode) -> Result<Self, HostLeaseError> {
        Self::acquire_path_with_limit(path, mode, HOST_LEASE_WAIT_LIMIT)
    }

    fn acquire_path_with_limit(
        path: &Path,
        mode: HostLeaseMode,
        limit: Duration,
    ) -> Result<Self, HostLeaseError> {
        Self::acquire_path_with_wait(path, mode, limit, None, |duration| {
            std::thread::sleep(duration);
            Ok(false)
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn guardian_custody(&mut self) -> io::Result<OwnedFd> {
        let holder = self
            ._holder
            .as_mut()
            .ok_or_else(|| io::Error::other("supervisor must own lease"))?;
        let fd = &mut holder._custody;
        let duplicate = fd.try_clone()?;
        // Neither cooperating holder may explicitly unlock the shared file
        // description: release is the last close after workload cleanup.
        fd.retain_until_last_close();
        Ok(duplicate.into())
    }

    pub(crate) fn acquire_supervised(
        mode: HostLeaseMode,
        scope: &OwnedFd,
        wait: impl FnMut(Duration) -> io::Result<bool>,
    ) -> Result<Self, HostLeaseError> {
        let path = std::env::var_os("CARRICK_HOST_LEASE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_LOCK_PATH));
        Self::acquire_path_with_wait(
            &path,
            mode,
            env_wait_limit()?,
            Some(scope.try_clone().map_err(HostLeaseError::ChildWait)?),
            wait,
        )
    }

    fn acquire_path_with_wait(
        path: &Path,
        mode: HostLeaseMode,
        limit: Duration,
        scope: Option<OwnedFd>,
        wait: impl FnMut(Duration) -> io::Result<bool>,
    ) -> Result<Self, HostLeaseError> {
        let fd = open_lock_file(path)?;
        Self::acquire_fd_with_wait(path, mode, limit, scope, wait, fd)
    }

    fn acquire_fd_with_wait(
        path: &Path,
        mode: HostLeaseMode,
        limit: Duration,
        scope: Option<OwnedFd>,
        mut wait: impl FnMut(Duration) -> io::Result<bool>,
        fd: OwnedFd,
    ) -> Result<Self, HostLeaseError> {
        let exclusive = match mode {
            HostLeaseMode::Carrick => false,
            HostLeaseMode::Docker | HostLeaseMode::Gate => true,
        };
        // Writer preference (#2375): a continuous stream of overlapping shared
        // holders never leaves the main lock free, so an exclusive request that
        // only polls it starves (3 h on carrick-m4, 2026-11-15). Every request
        // passes the turnstile first. An exclusive request holds it LOCK_EX for
        // its whole wait, so no new shared holder gets in; one that holds it
        // only for its single non-blocking attempt never waits while holding
        // it. Holders already in finish normally (no preemption), and the
        // order is always turnstile then lock, never an upgrade.
        let turnstile = open_lock_file(&turnstile_path(path))?;
        let flock_nb = |fd: &OwnedFd, op: libc::c_int| -> io::Result<bool> {
            // SAFETY: fd is a valid open file descriptor.
            if unsafe { libc::flock(fd.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) | Some(libc::EWOULDBLOCK) => Ok(false),
                _ => Err(err),
            }
        };
        let unlock = |fd: &OwnedFd| {
            // SAFETY: fd is a valid open file descriptor.
            unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_UN) };
        };
        let io_error = |source: io::Error| HostLeaseError::Io {
            path: path.to_path_buf(),
            source,
        };

        let held_shared = if exclusive {
            None
        } else {
            Some(SharedHold::count(&fd).map_err(io_error)?)
        };
        let reentrant = held_shared
            .as_ref()
            .is_some_and(|n| n.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let start = Instant::now();
        let mut waited = false;
        let mut queued = TurnstileHold(&turnstile, false);
        loop {
            let acquired = if exclusive {
                if !queued.1 {
                    queued.1 = flock_nb(&turnstile, libc::LOCK_EX).map_err(io_error)?;
                }
                queued.1 && flock_nb(&fd, libc::LOCK_EX).map_err(io_error)?
            } else if reentrant {
                flock_nb(&fd, libc::LOCK_SH).map_err(io_error)?
            } else if flock_nb(&turnstile, libc::LOCK_SH).map_err(io_error)? {
                let got = flock_nb(&fd, libc::LOCK_SH);
                unlock(&turnstile);
                got.map_err(io_error)?
            } else {
                false
            };
            if acquired {
                break;
            }
            if !waited {
                eprintln!(
                    "host-lease: waiting for {mode} at {} (HOST_LEASE_WAIT_LIMIT: {limit:?})",
                    path.display()
                );
                waited = true;
            }
            if start.elapsed() >= limit {
                return Err(HostLeaseError::Timeout {
                    path: path.to_path_buf(),
                    mode,
                    limit,
                });
            }
            let interrupted =
                wait(Duration::from_millis(100).min(limit.saturating_sub(start.elapsed())));
            if !matches!(interrupted, Ok(false)) {
                return Err(HostLeaseError::Io {
                    path: path.to_path_buf(),
                    source: match interrupted {
                        Err(error) => error,
                        _ => io::Error::new(
                            io::ErrorKind::Interrupted,
                            "lease runner died before admission",
                        ),
                    },
                });
            }
        }
        // Granted: let the next request through the turnstile.
        drop(queued);
        drop(turnstile);
        eprintln!("host-lease: acquired {mode} at {}", path.display());

        let fd = OwnedFileLock::from_locked(std::fs::File::from(fd));
        let mut lease =
            Self::serve(path, mode, fd, scope).map_err(|source| HostLeaseError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if let Some(count) = held_shared {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            lease._shared = Some(SharedHold(count));
        }
        Ok(lease)
    }

    fn serve(
        path: &Path,
        mode: HostLeaseMode,
        fd: OwnedFileLock,
        scope: Option<OwnedFd>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        // Keep AF_UNIX names short even when the checkout/TMPDIR is long.
        // TempDir creates a private 0700 directory; its random path is the
        // validation capability. It contains no transferable lock descriptor.
        let directory = tempfile::Builder::new()
            .prefix("carrick-lease-")
            .tempdir_in("/tmp")?;
        let socket = directory.path().join("lease.sock");
        let listener = UnixListener::bind(&socket)?;
        let metadata = fd.metadata()?;
        let (dev, ino) = (metadata.dev(), metadata.ino());
        let mut identity = vec![LEASE_PROTOCOL];
        identity.extend(serde_json::to_vec(&LeaseIdentity {
            dev,
            ino,
            mode,
            scope: scope.as_ref().map(ScopeIdentity::writer).transpose()?,
        })?);
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopping);
        let active = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let serving = Arc::clone(&active);
        // SAFETY: geteuid has no preconditions; delegation is owner-only.
        let owner = unsafe { libc::geteuid() };
        let server = std::thread::Builder::new()
            .name("host-lease-validation".into())
            .spawn(move || {
                let allowed = Mutex::new(std::collections::BTreeSet::new());
                // Scoped handlers are joined before the server drops its scope
                // writer. No stalled client can serialize nested admission.
                std::thread::scope(|threads| {
                    for connection in listener.incoming() {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let stream = match connection {
                            Ok(stream) => stream,
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        };
                        let key = stream.as_raw_fd();
                        {
                            let mut current = serving
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            // Register under the shutdown lock: close_admission
                            // either cancels this socket or prevents admission.
                            if stop.load(Ordering::Acquire) {
                                break;
                            }
                            let Ok(handle) = stream.try_clone() else {
                                continue;
                            };
                            current.insert(key, handle);
                        }
                        let serving = &serving;
                        let allowed = &allowed;
                        let identity = &identity;
                        let scope = scope.as_ref();
                        let handler = std::thread::Builder::new()
                            .name("host-lease-request".into())
                            .spawn_scoped(threads, move || {
                                let _ =
                                    serve_lease_request(&stream, owner, allowed, identity, scope);
                                serving
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&key);
                            });
                        if handler.is_err() {
                            serving
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&key);
                        }
                    }
                });
            })?;
        Ok(Self {
            _holder: Some(LeaseHolder {
                _custody: fd,
                directory,
                stopping,
                active,
                server: Some(server),
            }),
            _scope: None,
            socket,
            path: path.to_path_buf(),
            mode,
            _shared: None,
            _thread_bound: std::marker::PhantomData,
        })
    }

    /// Stop admitting scope writers while retaining flock through cleanup.
    pub(crate) fn close_admission(&mut self) {
        if let Some(holder) = &mut self._holder {
            holder.close_admission();
        }
    }

    /// Nested commands stay inside the supervisor's workload lifetime. The
    /// scope pipe (never a lock description) also covers fork without exec.
    pub fn configure_command(&self, command: &mut Command) -> io::Result<()> {
        crate::command::sanitize_cargo_package_env(command);
        command
            .env_remove("CARRICK_HOST_LEASE_FD")
            .env_remove("CARRICK_HOST_LEASE_MODE")
            .env(INHERITED_SOCKET, &self.socket)
            .env("CARRICK_HOST_LEASE_PATH", &self.path);
        if let Some(scope) = &self._scope {
            let scope = scope.try_clone()?;
            // SAFETY: explicit scope-pipe handoff, only async-signal-safe fcntl.
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(scope.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        Ok(())
    }

    fn inherit(
        path: &Path,
        requested: HostLeaseMode,
        socket: &Path,
    ) -> Result<Self, HostLeaseError> {
        use std::os::unix::fs::MetadataExt;
        let (identity, scope) =
            lease_request(socket, None).map_err(|e| HostLeaseError::Inherited(e.to_string()))?;
        if identity.mode != requested && identity.mode != HostLeaseMode::Gate {
            return Err(HostLeaseError::Inherited(format!(
                "cannot nest {requested} under {}; no lock upgrades",
                identity.mode
            )));
        }
        let expected =
            std::fs::metadata(path).map_err(|e| HostLeaseError::Inherited(e.to_string()))?;
        if identity.dev != expected.dev() || identity.ino != expected.ino() {
            return Err(HostLeaseError::Inherited(
                "holder does not lease the configured lock file".into(),
            ));
        }
        match (identity.scope, scope.as_ref()) {
            (Some(expected), Some(writer))
                if ScopeIdentity::writer(writer)
                    .map_err(|e| HostLeaseError::Inherited(e.to_string()))?
                    == expected => {}
            (None, None) => {}
            _ => {
                return Err(HostLeaseError::Inherited(
                    "holder returned the wrong scope writer".into(),
                ));
            }
        }
        Ok(Self {
            _holder: None,
            _scope: scope,
            socket: socket.to_path_buf(),
            path: path.to_path_buf(),
            mode: identity.mode,
            _shared: None,
            _thread_bound: std::marker::PhantomData,
        })
    }

    pub fn mode(&self) -> HostLeaseMode {
        self.mode
    }

    /// Whether an outer runner's lease is offered to this process.
    pub fn inherited() -> bool {
        std::env::var_os(INHERITED_SOCKET).is_some()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn run_command(
    mode: HostLeaseMode,
    check_load: bool,
    cmd_args: &[OsString],
) -> Result<i32, HostLeaseError> {
    if cmd_args.is_empty() {
        return Err(HostLeaseError::EmptyCommand);
    }
    if std::env::var_os("CARRICK_HOST_LEASE_FD").is_some() {
        return Err(HostLeaseError::Inherited(
            "obsolete fd handoff; restart the outer lease runner".into(),
        ));
    }

    if check_load {
        crate::host_load::check()?;
    }
    if std::env::var_os(INHERITED_SOCKET).is_none() {
        return crate::lease_supervisor::launch(mode, check_load, cmd_args);
    }
    let lease = HostLease::acquire(mode)?;
    if check_load {
        crate::host_load::check()?;
    }

    let prog = &cmd_args[0];
    let args = &cmd_args[1..];

    let mut command = std::process::Command::new(prog);
    command.args(args);
    lease
        .configure_command(&mut command)
        .map_err(|source| HostLeaseError::Io {
            path: lease.path().to_path_buf(),
            source,
        })?;

    let mut child = command.spawn().map_err(|e| HostLeaseError::Spawn {
        cmd: prog.to_string_lossy().to_string(),
        source: e,
    })?;

    let status = child.wait().map_err(HostLeaseError::ChildWait)?;

    let exit_code = extract_exit_code(&status);

    drop(lease);
    Ok(exit_code)
}

pub fn extract_exit_code(status: &ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(sig) = status.signal() {
                128 + sig
            } else {
                1
            }
        }
        #[cfg(not(unix))]
        {
            1
        }
    }
}

/// Disk floors are gate admission, never a measurement beside shared builds.
#[derive(clap::Args, Debug)]
pub struct DiskArgs {
    #[arg(long, default_value_t = 20)]
    pub floor_gib: u64,
    #[arg(long, default_value_t = 75)]
    pub warn_gib: u64,
}

pub fn check_disk(root: &Path, args: DiskArgs) -> Result<(), HostLeaseError> {
    let _lease = HostLease::acquire(HostLeaseMode::Gate)?;
    let result = (|| -> io::Result<()> {
        let output = Command::new("df").args(["-Pk"]).arg(root).output()?;
        if !output.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let kib = text
            .lines()
            .nth(1)
            .and_then(|line| line.split_whitespace().nth(3))
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other("unable to parse available KiB from df -Pk"))?;
        let free = kib / 1_048_576;
        if free < args.floor_gib {
            return Err(io::Error::other(format!(
                "only {free} GiB free (floor {} GiB); reclaim idle build output with just worktree-gc",
                args.floor_gib
            )));
        }
        println!(
            "disk: {free} GiB free (floor {} GiB, warning mark {} GiB)",
            args.floor_gib, args.warn_gib
        );
        Ok(())
    })();
    result.map_err(|source| HostLeaseError::Io {
        path: root.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    /// #2403: a merge group's macOS jobs wait longer than their own gate's
    /// guest phase only through an explicit, bounded override.
    #[test]
    fn wait_limit_defaults_and_accepts_only_bounded_whole_seconds() {
        use std::ffi::OsStr;
        assert_eq!(wait_limit(None).unwrap(), HOST_LEASE_WAIT_LIMIT);
        assert_eq!(
            wait_limit(Some(OsStr::new(""))).unwrap(),
            HOST_LEASE_WAIT_LIMIT,
            "an empty value is the workflow's no-override"
        );
        assert_eq!(
            wait_limit(Some(OsStr::new("7200"))).unwrap(),
            Duration::from_secs(7200)
        );
        assert_eq!(
            wait_limit(Some(OsStr::new("21600"))).unwrap(),
            Duration::from_secs(MAX_WAIT_LIMIT_SECS)
        );
        for bad in ["0", "-5", "1.5", "2h", "21601", " 60"] {
            assert!(
                matches!(
                    wait_limit(Some(OsStr::new(bad))),
                    Err(HostLeaseError::InvalidWaitLimit { .. })
                ),
                "{bad:?} must be refused"
            );
        }
    }

    /// True while some exclusive request holds `lock`'s turnstile (it is queued).
    fn writer_queued(lock: &Path) -> bool {
        let probe = open_lock_file(&turnstile_path(lock)).unwrap();
        // SAFETY: probe is open.
        if unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_UN) };
            false
        } else {
            true
        }
    }

    /// Wait (hang-guarded) until `cond` holds.
    fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let start = Instant::now();
        while !cond() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "never saw {what}"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// What the stream test's threads report to its driver, in one channel so
    /// the driver sees them in the order they happened.
    enum StreamEvent {
        /// Holder `id` was granted its shared lease; `order` is its rank.
        Held { id: usize, order: usize },
        /// The writer holds the turnstile (it is queued), and keeps holding it
        /// until it is granted or gives up.
        Queued,
        /// The writer finished: granted or not, and its rank.
        WriterDone { granted: bool, order: usize },
    }

    /// A shared holder on its own thread: it reports once it holds, then holds
    /// until released. `admitted` runs between the grant and the report.
    struct StreamHolder {
        id: usize,
        release: std::sync::mpsc::Sender<()>,
        join: std::thread::JoinHandle<()>,
    }

    impl StreamHolder {
        fn spawn(
            id: usize,
            lock: &std::sync::Arc<PathBuf>,
            order: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
            events: &std::sync::mpsc::Sender<StreamEvent>,
            admitted: Option<Box<dyn FnOnce() + Send>>,
        ) -> Self {
            let (release, release_rx) = std::sync::mpsc::channel::<()>();
            let (lock, order) = (std::sync::Arc::clone(lock), std::sync::Arc::clone(order));
            let events = events.clone();
            let join = std::thread::spawn(move || {
                let lease = HostLease::acquire_path_with_limit(
                    &lock,
                    HostLeaseMode::Carrick,
                    Duration::from_secs(20),
                )
                .unwrap();
                if let Some(admitted) = admitted {
                    admitted();
                }
                let order = order.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = events.send(StreamEvent::Held { id, order });
                let _ = release_rx.recv();
                drop(lease);
            });
            Self { id, release, join }
        }

        fn release(self) {
            let _ = self.release.send(());
            self.join.join().unwrap();
        }
    }

    /// The writer of the stream test: a gate request through the production
    /// wait callback. The callback runs only after a refused attempt; when this
    /// request then holds the turnstile it reports `Queued` (once).
    fn gate_writer(
        lock: &std::sync::Arc<PathBuf>,
        order: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        start: Option<std::sync::mpsc::Receiver<()>>,
        events: &std::sync::mpsc::Sender<StreamEvent>,
    ) -> std::thread::JoinHandle<()> {
        let (lock, order) = (std::sync::Arc::clone(lock), std::sync::Arc::clone(order));
        let events = events.clone();
        std::thread::spawn(move || {
            if let Some(start) = start {
                start.recv().unwrap();
            }
            let mut reported = false;
            let lease = HostLease::acquire_path_with_wait(
                &lock,
                HostLeaseMode::Gate,
                Duration::from_secs(5),
                None,
                |duration| {
                    if !reported && writer_queued(&lock) {
                        reported = true;
                        let _ = events.send(StreamEvent::Queued);
                    }
                    std::thread::sleep(duration);
                    Ok(false)
                },
            );
            let order = order.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = events.send(StreamEvent::WriterDone {
                granted: lease.is_ok(),
                order,
            });
        })
    }

    /// #2375: under a continuous stream of shared holders, where each next
    /// holder is admitted BEFORE the previous one releases (so the lock is
    /// never free), an exclusive request is granted after the holder already
    /// in releases, ahead of every shared request that starts after it
    /// queued. On main before #2375 the stream never leaves a gap, and the
    /// writer starves until its limit.
    ///
    /// #2436: "behind the writer" is decided by the event order, never by a
    /// holder's silence. The protocol orders a shared request against the
    /// writer when it takes the turnstile, and a holder reports only after
    /// `acquire` returns, so a holder that has not reported when the writer
    /// queues may already hold the lock. Such a pending holder is released
    /// in whatever order it reports; only a holder spawned after `Queued` is
    /// asserted to follow the writer. Time is only a hang guard.
    ///
    /// `report_after_queued` forces that pending case: the first next holder
    /// is granted before the writer starts, starts it, and reports only after
    /// the driver has seen `Queued`.
    fn stream_against_writer(report_after_queued: bool) {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let lock = Arc::new(dir.path().join("host.lock"));
        let order = Arc::new(AtomicUsize::new(0));
        let (events, event_rx) = mpsc::channel();
        let next_event = || {
            event_rx
                .recv_timeout(Duration::from_secs(30))
                .expect("the stream stalled")
        };
        let mut current = StreamHolder::spawn(0, &lock, &order, &events, None);
        assert!(matches!(next_event(), StreamEvent::Held { id: 0, .. }));
        let (mut observed, start, mut first_admitted) = if report_after_queued {
            let (start_tx, start_rx) = mpsc::channel::<()>();
            let (observed_tx, observed_rx) = mpsc::channel::<()>();
            let hook: Box<dyn FnOnce() + Send> = Box::new(move || {
                start_tx.send(()).unwrap();
                observed_rx.recv().unwrap();
            });
            (Some(observed_tx), Some(start_rx), Some(hook))
        } else {
            (None, None, None)
        };
        let writer = gate_writer(&lock, &order, start, &events);
        let mut handoffs = 0u32;
        let pending = loop {
            // Admit the next shared holder while the current one still holds.
            let next = StreamHolder::spawn(
                handoffs as usize + 1,
                &lock,
                &order,
                &events,
                first_admitted.take(),
            );
            match next_event() {
                // Overlapped handoff: the stream goes on (what starves a polling writer).
                StreamEvent::Held { id, .. } if id == next.id => {
                    std::mem::replace(&mut current, next).release();
                    handoffs += 1;
                }
                StreamEvent::Queued => break next,
                StreamEvent::WriterDone { granted, .. } => panic!(
                    "the exclusive request finished (granted: {granted}) unqueued while a \
                     shared holder held, after {handoffs} overlapped shared handoffs"
                ),
                StreamEvent::Held { id, .. } => panic!("unexpected holder {id}"),
            }
        };
        if let Some(observed) = observed.take() {
            observed.send(()).unwrap();
        }
        // The writer holds the turnstile until it is granted: a shared
        // request that starts now must be granted after it.
        let after = StreamHolder::spawn(pending.id + 1, &lock, &order, &events, None);
        let after_id = after.id;
        current.release();
        let (mut pending, mut after) = (Some(pending), Some(after));
        let (mut writer_done, mut after_at) = (None, None);
        while writer_done.is_none() || after_at.is_none() {
            match next_event() {
                StreamEvent::Held { id, .. } if pending.as_ref().is_some_and(|p| p.id == id) => {
                    pending.take().unwrap().release();
                }
                StreamEvent::Held { id, order } if id == after_id => {
                    after_at = Some(order);
                    after.take().unwrap().release();
                }
                StreamEvent::WriterDone { granted, order } => writer_done = Some((granted, order)),
                StreamEvent::Held { id, .. } => panic!("unexpected holder {id}"),
                StreamEvent::Queued => panic!("the writer reported Queued twice"),
            }
        }
        if let Some(pending) = pending {
            pending.release();
        }
        writer.join().unwrap();
        let ((granted, writer_at), after_at) = (writer_done.unwrap(), after_at.unwrap());
        assert!(
            granted,
            "the exclusive request starved ({handoffs} overlapped shared handoffs)"
        );
        assert!(
            writer_at < after_at,
            "a shared holder ({after_at}) that started after the exclusive request queued got \
             in ahead of it ({writer_at})"
        );
    }

    #[test]
    fn exclusive_request_is_granted_ahead_of_a_continuous_shared_stream() {
        stream_against_writer(false);
    }

    /// #2436 red witness: CI's "a shared holder (1) got in ahead of the queued
    /// exclusive request (2)", forced by barriers instead of by load.
    #[test]
    fn a_holder_admitted_before_the_writer_queued_but_reporting_after_is_not_behind_it() {
        stream_against_writer(true);
    }

    /// #2378 review P0: a queued exclusive request that gives up while an
    /// unrelated fork holds a copy of its turnstile fd must still release the
    /// turnstile, or every later request blocks. The writer stays queued, via
    /// the production wait callback, until the child confirms it holds a copy
    /// of the turnstile; then the writer is cancelled (time is only a hang guard).
    #[test]
    fn an_abandoned_queue_slot_is_released_even_with_a_forked_copy() {
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let lock = std::sync::Arc::new(dir.path().join("host.lock"));
        let shared = HostLease::acquire_path(&lock, HostLeaseMode::Carrick).unwrap();
        let (queued_tx, queued_rx) = mpsc::channel::<()>();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let writer = {
            let lock = std::sync::Arc::clone(&lock);
            std::thread::spawn(move || {
                let mut first = true;
                // Called only while queued (the turnstile held, the lock busy).
                let cancelled = HostLease::acquire_path_with_wait(
                    &lock,
                    HostLeaseMode::Gate,
                    Duration::from_secs(30),
                    None,
                    |_| {
                        if first {
                            first = false;
                            queued_tx.send(()).unwrap();
                            go_rx.recv_timeout(Duration::from_secs(20)).unwrap();
                        }
                        Ok(true) // cancel: the lease runner died before admission
                    },
                );
                matches!(cancelled, Err(HostLeaseError::Io { .. }))
            })
        };
        queued_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        let turnstile = {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(turnstile_path(&lock)).unwrap();
            (meta.dev(), meta.ino())
        };
        // SAFETY: sysconf has no preconditions.
        let max_fd =
            unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(256, 1 << 20) as libc::c_int;
        let (mut gate, mut ack) = ([0; 2], [0; 2]);
        assert_eq!(unsafe { libc::pipe(gate.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(ack.as_mut_ptr()) }, 0);
        // SAFETY: the child calls only async-signal-safe functions (fstat,
        // close, write, read, _exit). It keeps its copies of the queued writer's
        // turnstile fd and its two pipe ends, closes every other inherited fd
        // (so it never holds another test's pipes or sockets open), reports
        // whether it holds the turnstile, and waits.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                let mut kept = 0u8;
                for fd in 3..max_fd {
                    if fd == gate[0] || fd == ack[1] {
                        continue;
                    }
                    let mut st: libc::stat = std::mem::zeroed();
                    let keep = libc::fstat(fd, &raw mut st) == 0
                        && st.st_dev as u64 == turnstile.0
                        && st.st_ino as u64 == turnstile.1;
                    if keep {
                        kept = 1;
                    } else {
                        libc::close(fd);
                    }
                }
                libc::write(ack[1], (&raw const kept).cast(), 1);
                let mut byte = 0u8;
                libc::read(gate[0], (&raw mut byte).cast(), 1);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(gate[0]);
            libc::close(ack[1]);
        }
        let mut kept = 0u8;
        assert_eq!(unsafe { libc::read(ack[0], (&raw mut kept).cast(), 1) }, 1);
        let release_child = || unsafe {
            libc::write(gate[1], [1u8].as_ptr().cast(), 1);
            libc::close(gate[1]);
            libc::close(ack[0]);
            let mut status = 0;
            libc::waitpid(child, &raw mut status, 0);
        };
        if kept != 1 {
            release_child();
            panic!("the child never inherited the queued writer's turnstile");
        }
        go_tx.send(()).unwrap();
        assert!(
            writer.join().unwrap(),
            "the writer should have been cancelled"
        );
        drop(shared);
        let after = HostLease::acquire_path_with_limit(
            &lock,
            HostLeaseMode::Carrick,
            Duration::from_secs(1),
        );
        release_child();
        assert!(
            after.is_ok(),
            "the abandoned turnstile still blocks new requests"
        );
    }

    /// #2378 review P0: re-entry follows the lock file, not its spelling.
    #[test]
    fn a_shared_holder_reenters_through_another_spelling_of_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("alias")).unwrap();
        let lock = std::sync::Arc::new(dir.path().join("real/host.lock"));
        let first = HostLease::acquire_path(&lock, HostLeaseMode::Carrick).unwrap();
        let writer = {
            let lock = std::sync::Arc::clone(&lock);
            std::thread::spawn(move || {
                HostLease::acquire_path_with_limit(
                    &lock,
                    HostLeaseMode::Gate,
                    Duration::from_secs(5),
                )
                .is_ok()
            })
        };
        until("the queued writer", || writer_queued(&lock));
        let again = HostLease::acquire_path_with_limit(
            &dir.path().join("alias/host.lock"),
            HostLeaseMode::Carrick,
            Duration::from_secs(1),
        );
        assert!(
            again.is_ok(),
            "the re-entrant request through an alias deadlocked behind the writer"
        );
        drop((first, again));
        assert!(writer.join().unwrap());
    }

    /// #2378 review P0: a thread holding a direct shared lease that asks for
    /// another must not queue behind a writer that waits for its first one.
    #[test]
    fn a_thread_holding_a_shared_lease_reenters_past_a_queued_writer() {
        let dir = tempfile::tempdir().unwrap();
        let lock = std::sync::Arc::new(dir.path().join("host.lock"));
        let first = HostLease::acquire_path(&lock, HostLeaseMode::Carrick).unwrap();
        let writer = {
            let lock = std::sync::Arc::clone(&lock);
            std::thread::spawn(move || {
                HostLease::acquire_path_with_limit(
                    &lock,
                    HostLeaseMode::Gate,
                    Duration::from_secs(5),
                )
                .is_ok()
            })
        };
        until("the queued writer", || writer_queued(&lock));
        let again = HostLease::acquire_path_with_limit(
            &lock,
            HostLeaseMode::Carrick,
            Duration::from_secs(1),
        );
        assert!(
            again.is_ok(),
            "the re-entrant shared request deadlocked behind the writer"
        );
        drop((first, again));
        assert!(writer.join().unwrap());
    }

    /// #2375 review: a planted symlink or a non-regular file at the lock or the
    /// turnstile path is refused, never followed or chmodded.
    #[test]
    fn a_symlink_or_non_regular_lock_or_turnstile_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A symlink at the turnstile path, beside a fine lock.
        let lock = dir.path().join("host.lock");
        std::os::unix::fs::symlink(&victim, turnstile_path(&lock)).unwrap();
        let refused =
            HostLease::acquire_path_with_limit(&lock, HostLeaseMode::Gate, Duration::ZERO);
        assert!(
            matches!(
                refused,
                Err(HostLeaseError::UnsafeLockFile {
                    reason: "it is a symbolic link",
                    ..
                })
            ),
            "{:?}",
            refused.err()
        );
        // ...and at the lock path itself.
        let lock2 = dir.path().join("host2.lock");
        std::os::unix::fs::symlink(&victim, &lock2).unwrap();
        assert!(matches!(
            HostLease::acquire_path_with_limit(&lock2, HostLeaseMode::Carrick, Duration::ZERO),
            Err(HostLeaseError::UnsafeLockFile { .. })
        ));
        // The victim was never widened.
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A directory at the lock path is not a regular file.
        let lock3 = dir.path().join("host3.lock");
        std::fs::create_dir(&lock3).unwrap();
        assert!(matches!(
            HostLease::acquire_path_with_limit(&lock3, HostLeaseMode::Carrick, Duration::ZERO),
            Err(HostLeaseError::UnsafeLockFile { .. }) | Err(HostLeaseError::Io { .. })
        ));
        // A plain file this account creates still works, at 0666.
        let lock4 = dir.path().join("host4.lock");
        drop(
            HostLease::acquire_path_with_limit(&lock4, HostLeaseMode::Carrick, Duration::ZERO)
                .unwrap(),
        );
        assert_eq!(
            std::fs::metadata(&lock4).unwrap().permissions().mode() & 0o777,
            0o666
        );
        assert_eq!(
            std::fs::metadata(turnstile_path(&lock4))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o666
        );
    }

    /// No preemption, and shared holders resume after the writer releases.
    #[test]
    fn a_waiting_exclusive_request_never_preempts_a_shared_holder() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("host.lock");
        let shared = HostLease::acquire_path(&lock, HostLeaseMode::Carrick).unwrap();
        // A queued writer times out while the shared holder keeps its lease...
        assert!(matches!(
            HostLease::acquire_path_with_limit(
                &lock,
                HostLeaseMode::Gate,
                Duration::from_millis(300)
            ),
            Err(HostLeaseError::Timeout { .. })
        ));
        // ...and its abandoned queue slot doesn't block new shared holders.
        let second = HostLease::acquire_path_with_limit(
            &lock,
            HostLeaseMode::Carrick,
            Duration::from_millis(300),
        );
        assert!(second.is_ok());
        drop((shared, second));
        assert!(
            HostLease::acquire_path_with_limit(
                &lock,
                HostLeaseMode::Gate,
                Duration::from_millis(300)
            )
            .is_ok()
        );
    }

    #[test]
    fn closed_admission_refuses_later_nested_request() {
        let lock = NamedTempFile::new().unwrap();
        let mut holder = HostLease::acquire_path(lock.path(), HostLeaseMode::Gate).unwrap();
        assert!(HostLease::inherit(lock.path(), HostLeaseMode::Carrick, &holder.socket).is_ok());
        holder.close_admission();
        assert!(HostLease::inherit(lock.path(), HostLeaseMode::Carrick, &holder.socket).is_err());
        assert!(HostLease::try_exclusive(lock.path()).unwrap().is_none());
    }

    #[test]
    fn client_scope_writer_prevents_cleanup() {
        let lock = NamedTempFile::new().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let mut holder = HostLease::acquire_path_with_wait(
            lock.path(),
            HostLeaseMode::Gate,
            Duration::ZERO,
            Some(writer.into()),
            |_| Ok(false),
        )
        .unwrap();
        let client =
            HostLease::inherit(lock.path(), HostLeaseMode::Carrick, &holder.socket).unwrap();
        holder.close_admission();
        let mut lifetime = std::fs::File::from(OwnedFd::from(reader));
        let result = crate::lease_supervisor::complete_lifetime_cleanup(
            &mut lifetime,
            Instant::now() + Duration::from_millis(20),
        );
        assert!(matches!(
            result,
            Err(HostLeaseError::Cleanup {
                operation: "workload lifetime EOF",
                source,
            }) if source.kind() == io::ErrorKind::TimedOut
        ));
        assert!(HostLease::try_exclusive(lock.path()).unwrap().is_none());
        drop(client);
        crate::lease_supervisor::complete_lifetime_cleanup(
            &mut lifetime,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
    }

    #[test]
    fn concurrent_nested_requests_complete_while_partial_request_waits() {
        let lock = NamedTempFile::new().unwrap();
        let holder = HostLease::acquire_path(lock.path(), HostLeaseMode::Gate).unwrap();
        let mut partial = UnixStream::connect(&holder.socket).unwrap();
        partial.write_all(&[LEASE_PROTOCOL]).unwrap();
        // Model a descheduled descendant, beyond the former 100 ms budget.
        std::thread::sleep(Duration::from_millis(250));
        std::thread::scope(|threads| {
            let requests: Vec<_> = (0..16)
                .map(|_| {
                    threads.spawn(|| {
                        HostLease::inherit(lock.path(), HostLeaseMode::Carrick, &holder.socket)
                            .expect("nested request blocked behind partial request")
                            .mode()
                    })
                })
                .collect();
            for request in requests {
                assert_eq!(request.join().unwrap(), HostLeaseMode::Gate);
            }
        });
        // Other requests finished without evicting the delayed descendant.
        partial
            .write_all(&[0; 5])
            .expect("delayed request was refused");
        assert_eq!(
            read_validation_identity(partial).unwrap().0.mode,
            HostLeaseMode::Gate
        );
    }

    #[test]
    fn server_rejects_unversioned_request() {
        let lock = NamedTempFile::new().unwrap();
        let holder = HostLease::acquire_path(lock.path(), HostLeaseMode::Gate).unwrap();
        let mut client = UnixStream::connect(&holder.socket).unwrap();
        client.write_all(&[0; 5]).unwrap();
        let start = Instant::now();
        let error = read_validation_identity(client).err().unwrap();
        assert!(
            error.to_string().contains("lease protocol mismatch"),
            "{error}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn client_reports_old_server_protocol_mismatch() {
        use std::io::Read;
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("old.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(VALIDATION_LIMIT)).unwrap();
            let mut old_request = [0; 5];
            stream.read_exact(&mut old_request).unwrap();
            // The old protocol rejects the new magic as an invalid operation,
            // leaving one unread byte when closing the socket.
        });
        let start = Instant::now();
        let error = lease_request(&socket, None).err().unwrap();
        server.join().unwrap();
        assert!(
            error.to_string().contains("lease protocol mismatch"),
            "{error}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn validation_reports_protocol_mismatch_immediately() {
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(b"{").unwrap(); // Old unversioned JSON peer stays open.
        let start = Instant::now();
        let error = read_validation_identity(client).err().unwrap();
        assert!(
            error.to_string().contains("lease protocol mismatch"),
            "{error}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn validation_reads_identity_after_peer_closed() {
        // Run the Linux syscall model in its own process. No process-global
        // injection or serialization affects the ordinary parallel test suite.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "host_lease::tests::closed_validation_peer_fixture",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "closed-peer validation failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    #[ignore = "isolated closed-peer fixture invoked by its parent regression"]
    fn closed_validation_peer_fixture() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let reply = LeaseIdentity {
            dev: 1,
            ino: 2,
            mode: HostLeaseMode::Gate,
            scope: None,
        };
        server.write_all(&[LEASE_PROTOCOL]).unwrap();
        server
            .write_all(&serde_json::to_vec(&reply).unwrap())
            .unwrap();
        drop(server); // Happens before ANY client read or socket configuration.
        #[cfg(target_os = "linux")]
        reject_closed_peer_timeout_option(client.as_raw_fd());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(
            client
                .set_read_timeout(Some(VALIDATION_LIMIT))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL),
            "Darwin closed-peer failure must be active before testing validation",
        );
        let (identity, scope) = read_validation_identity(client).unwrap();
        assert!(scope.is_none());
        assert_eq!(identity.dev, reply.dev);
        assert_eq!(identity.ino, reply.ino);
        assert_eq!(identity.mode, HostLeaseMode::Gate);
        assert!(identity.scope.is_none());
    }

    #[cfg(target_os = "linux")]
    fn reject_closed_peer_timeout_option(fd: libc::c_int) {
        // Darwin's sosetoptlock rejects options after AF_UNIX peer teardown.
        // Linux permits SO_RCVTIMEO then, so model ONLY that operation on this
        // already-disconnected fd. This is a syscall witness, not a sandbox.
        let arg_low = std::mem::offset_of!(libc::seccomp_data, args) as u32
            + if cfg!(target_endian = "big") { 4 } else { 0 };
        let mut filter = [
            (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
            (
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                0,
                5,
                libc::SYS_setsockopt as u32,
            ),
            (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, arg_low),
            (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 3, fd as u32),
            (
                libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
                0,
                0,
                arg_low + 16,
            ),
            (
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                0,
                1,
                libc::SO_RCVTIMEO as u32,
            ),
            (
                libc::BPF_RET | libc::BPF_K,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | libc::EINVAL as u32,
            ),
            (libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        ]
        .map(|(code, jt, jf, k)| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        });
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: this isolated test thread owns the filter storage; prctl
        // copies it synchronously. All other syscalls remain permitted.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(
                libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program),
                0
            );
        }
    }

    #[test]
    fn validation_requires_eof_within_one_deadline() {
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(&[LEASE_PROTOCOL]).unwrap();
        server
            .write_all(br#"{"dev":1,"ino":2,"mode":"gate","scope":null}"#)
            .unwrap();
        // Keep the peer open with an otherwise complete identity. Validation
        // must await EOF within the supplied budget, not accept partial framing.
        let error =
            read_validation_identity_until(&client, Instant::now() + Duration::from_millis(10))
                .err()
                .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn validation_rejects_incomplete_and_oversized_closed_replies() {
        for reply in [b"{".to_vec(), vec![b' '; 4097]] {
            let (client, mut server) = UnixStream::pair().unwrap();
            server.write_all(&[LEASE_PROTOCOL]).unwrap();
            server.write_all(&reply).unwrap();
            drop(server);
            let error = read_validation_identity(client).err().unwrap();
            if reply.len() > 4096 {
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert!(error.to_string().contains("exceeds 4096 bytes"));
            } else {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
        }
    }

    #[test]
    fn unrelated_fork_exec_cannot_extend_host_lease() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let lease = HostLease::acquire_path(file.path(), HostLeaseMode::Gate).unwrap();
        let immediate = crate::lock_file::tests::with_unrelated_fork_exec(
            || {
                drop(lease);
                HostLease::try_exclusive(file.path()).unwrap().is_some()
            },
            || assert!(HostLease::try_exclusive(file.path()).unwrap().is_some()),
        );
        assert!(
            immediate,
            "unrelated pre-exec child retained dropped host lease despite CLOEXEC"
        );
    }

    #[test]
    fn gate_and_docker_exclude_all_other_modes() {
        for holder in [
            HostLeaseMode::Gate,
            HostLeaseMode::Docker,
            HostLeaseMode::Carrick,
        ] {
            for contender in [
                HostLeaseMode::Gate,
                HostLeaseMode::Docker,
                HostLeaseMode::Carrick,
            ] {
                if holder == HostLeaseMode::Carrick && contender == HostLeaseMode::Carrick {
                    continue;
                }
                let temp = NamedTempFile::new().unwrap();
                let held = HostLease::acquire_path(temp.path(), holder).unwrap();
                let blocked =
                    HostLease::acquire_path_with_limit(temp.path(), contender, Duration::ZERO);
                assert!(
                    matches!(blocked, Err(HostLeaseError::Timeout { .. })),
                    "{holder} must exclude {contender}"
                );
                drop(held);
                HostLease::acquire_path_with_limit(temp.path(), contender, Duration::ZERO).unwrap();
            }
        }
    }

    #[test]
    fn nested_validation_never_owns_or_downgrades_gate() {
        let temp = NamedTempFile::new().unwrap();
        let gate = HostLease::acquire_path(temp.path(), HostLeaseMode::Gate).unwrap();
        let nested = HostLease::inherit(temp.path(), HostLeaseMode::Carrick, &gate.socket).unwrap();
        assert_eq!(nested.mode(), HostLeaseMode::Gate);
        assert!(nested._holder.is_none());
        assert!(matches!(
            HostLease::acquire_path_with_limit(temp.path(), HostLeaseMode::Carrick, Duration::ZERO),
            Err(HostLeaseError::Timeout { .. })
        ));
        drop(gate);
        HostLease::acquire_path_with_limit(temp.path(), HostLeaseMode::Gate, Duration::ZERO)
            .unwrap();
        assert!(
            HostLease::inherit(temp.path(), HostLeaseMode::Carrick, &nested.socket).is_err(),
            "stale capability must fail closed"
        );
    }

    #[test]
    fn socket_refuses_unadmitted_uid_and_forged_delegation() {
        // Real peer credentials come from the connected socket, never the
        // request's uid. Exercise the exact production request handler.
        let uid = unsafe { libc::geteuid() };
        let owner = uid.checked_add(1).unwrap();
        for admitted in [false, true] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let mut request = [LEASE_PROTOCOL, 1, 0, 0, 0, 0];
            request[2..].copy_from_slice(&owner.to_le_bytes());
            client.write_all(&request).unwrap();
            let mut allowed = std::collections::BTreeSet::new();
            if admitted {
                allowed.insert(uid);
            }
            let allowed = Mutex::new(allowed);
            let error = serve_lease_request(&server, owner, &allowed, b"{}", None).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(!allowed.lock().unwrap().contains(&owner));
        }
    }

    #[test]
    fn closing_socket_admission_releases_server_scope_but_keeps_flock() {
        use std::io::Read;
        let lock = NamedTempFile::new().unwrap();
        let (mut reader, writer) = std::io::pipe().unwrap();
        let mut holder = HostLease::acquire_path_with_wait(
            lock.path(),
            HostLeaseMode::Gate,
            Duration::ZERO,
            Some(writer.into()),
            |_| Ok(false),
        )
        .unwrap();
        // An idle authenticated connection cannot delay cancellation.
        let _idle = UnixStream::connect(&holder.socket).unwrap();
        holder.close_admission();
        let mut event = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut event, 1, 1000) }, 1);
        assert_eq!(
            reader.read(&mut [0]).unwrap(),
            0,
            "server kept a scope writer"
        );
        assert!(matches!(
            HostLease::acquire_path_with_limit(lock.path(), HostLeaseMode::Carrick, Duration::ZERO),
            Err(HostLeaseError::Timeout { .. })
        ));
        assert!(HostLease::inherit(lock.path(), HostLeaseMode::Carrick, &holder.socket).is_err());
    }

    #[test]
    fn nested_validation_rejects_upgrades_wrong_path_and_stale_socket() {
        let temp = NamedTempFile::new().unwrap();
        let other = NamedTempFile::new().unwrap();
        let shared = HostLease::acquire_path(temp.path(), HostLeaseMode::Carrick).unwrap();
        assert!(HostLease::inherit(temp.path(), HostLeaseMode::Gate, &shared.socket).is_err());
        assert!(HostLease::inherit(other.path(), HostLeaseMode::Carrick, &shared.socket).is_err());
        assert!(HostLease::inherit(temp.path(), HostLeaseMode::Carrick, other.path()).is_err());
    }

    #[test]
    fn shared_and_shared_coexist() {
        let temp = NamedTempFile::new().expect("create temp file");
        let path = temp.path();

        let lease1 =
            HostLease::acquire_path(path, HostLeaseMode::Carrick).expect("acquire lease 1");
        let lease2 =
            HostLease::acquire_path(path, HostLeaseMode::Carrick).expect("acquire lease 2");

        assert!(lease1._holder.is_some());
        assert!(lease2._holder.is_some());

        drop(lease1);
        drop(lease2);
    }

    #[test]
    fn exclusive_blocks_while_shared_held() {
        let temp = NamedTempFile::new().expect("create temp file");
        let path = temp.path();

        let shared_lease =
            HostLease::acquire_path(path, HostLeaseMode::Carrick).expect("acquire shared lease");

        // Open a second file description to the same file
        let path_str = path.to_str().unwrap();
        let c_path = CString::new(path_str).unwrap();
        // SAFETY: c_path is a valid null-terminated string.
        let fd2 = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        assert!(fd2 >= 0, "open fd2 failed");

        // Non-blocking exclusive lock attempt must fail with EWOULDBLOCK
        // SAFETY: fd2 is an open file descriptor.
        let ret = unsafe { libc::flock(fd2, libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(ret, -1);
        let err = io::Error::last_os_error();
        assert_eq!(err.raw_os_error(), Some(libc::EWOULDBLOCK));

        // Drop the shared lease, releasing the lock
        drop(shared_lease);

        // Release is immediate even if an unrelated fork has not executed yet.
        let _exclusive =
            HostLease::acquire_path_with_limit(path, HostLeaseMode::Docker, Duration::ZERO)
                .expect("exclusive lock should succeed after shared dropped");

        // SAFETY: fd2 is an open file descriptor.
        unsafe {
            libc::flock(fd2, libc::LOCK_UN);
            libc::close(fd2);
        }
    }

    #[test]
    fn shared_blocks_while_exclusive_held() {
        let temp = NamedTempFile::new().expect("create temp file");
        let path = temp.path();

        let exclusive_lease =
            HostLease::acquire_path(path, HostLeaseMode::Docker).expect("acquire exclusive lease");

        // Open a second file description to the same file
        let path_str = path.to_str().unwrap();
        let c_path = CString::new(path_str).unwrap();
        // SAFETY: c_path is a valid null-terminated string.
        let fd2 = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        assert!(fd2 >= 0, "open fd2 failed");

        // Non-blocking shared lock attempt must fail with EWOULDBLOCK
        // SAFETY: fd2 is an open file descriptor.
        let ret = unsafe { libc::flock(fd2, libc::LOCK_SH | libc::LOCK_NB) };
        assert_eq!(ret, -1);
        let err = io::Error::last_os_error();
        assert_eq!(err.raw_os_error(), Some(libc::EWOULDBLOCK));

        // Drop the exclusive lease, releasing the lock
        drop(exclusive_lease);

        // Release is immediate even if an unrelated fork has not executed yet.
        let _shared =
            HostLease::acquire_path_with_limit(path, HostLeaseMode::Carrick, Duration::ZERO)
                .expect("shared lock should succeed after exclusive dropped");

        // SAFETY: fd2 is an open file descriptor.
        unsafe {
            libc::flock(fd2, libc::LOCK_UN);
            libc::close(fd2);
        }
    }
}
