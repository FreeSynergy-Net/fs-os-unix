//! The listen side of the Unix link: a socket below the open private folder of the person, owned by one process at a time.
//!
//! Pattern: Factory + RAII - [`listen`] builds a [`UnixListening`]: the lock file `<name>.lock` is taken FIRST and held for the life of
//! the listener (two starts cannot both win), only then is an old socket looked at (removed only when nobody answers on it), the
//! socket is bound, its mode set to the owner alone BEFORE `listen`, and dropping the value removes the socket while the lock is still
//! held (never a successor's). Linux has no `bindat`: the socket is bound on `/proc/self/fd/<folder>/<name>`, which names the folder
//! through the open handle, and that this path still names the handle's folder is checked before `listen`. Every other step is
//! relative to the handle (`openat`, `statat`, `unlinkat`), so no path is looked up a second time.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use fs_core_os::sealed::Sealed;
use fs_core_os::{Answer, Link, ListenPlace, Listener, Listening, Refusal, RefusedReason};
use rustix::event::{PollFd, PollFlags};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, flock, fstat, openat, statat, unlinkat,
};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen as listen_on, socket_with,
};

use crate::link_unix::UnixLink;

/// The longest path of a Unix socket the system takes (`sun_path` is 108 bytes with the closing zero).
const SUN_PATH_MAX: usize = 107;

fn refused(reason: RefusedReason) -> Refusal {
    Refusal::Refused(reason)
}

/// A listening socket of this process.
struct UnixListening {
    socket: UnixListener,
    folder: OwnedFd,
    name: String,
    _lock: OwnedFd,
}

impl Drop for UnixListening {
    fn drop(&mut self) {
        // Nothing to do when it is gone; the fields, and with them the lock, drop after this.
        let _ = unlinkat(&self.folder, self.name.as_str(), AtFlags::empty());
    }
}

impl Sealed for UnixListening {}

impl Listening for UnixListening {
    fn accept(&self, wait: Duration) -> io::Result<Option<Link>> {
        let timeout = rustix::time::Timespec {
            tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(wait.subsec_nanos()),
        };
        let mut fds = [PollFd::new(&self.socket, PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => return Ok(None),
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
        match self.socket.accept() {
            Ok((stream, _)) => Ok(Some(Link::new(Box::new(UnixLink(stream))))),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Takes the lock file of `name` below `folder`, or says a live listener owns it.
fn take_lock(folder: &OwnedFd, name: &str) -> Answer<OwnedFd> {
    let file = format!("{name}.lock");
    let lock = openat(
        folder,
        file.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| refused(RefusedReason::Unlookable))?;
    match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(lock),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(refused(RefusedReason::Busy)),
        Err(_) => Err(refused(RefusedReason::Unlookable)),
    }
}

/// Removes what is at `name` only when it is a socket nobody answers on; a live listener is `Busy`, a file that is no socket is `WrongKind`.
fn clear_stale(folder: &OwnedFd, name: &str, path: &str) -> Answer<()> {
    let seen = match statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(_) => return Err(refused(RefusedReason::Unlookable)),
    };
    if FileType::from_raw_mode(seen.st_mode) != FileType::Socket {
        return Err(refused(RefusedReason::WrongKind));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(refused(RefusedReason::Busy)),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            unlinkat(folder, name, AtFlags::empty()).map_err(|_| refused(RefusedReason::Unlookable))
        }
        Err(_) => Err(refused(RefusedReason::Unlookable)),
    }
}

/// The path that names the folder through the open handle must still name the handle's own folder.
fn same_folder(folder: &OwnedFd) -> bool {
    let dir = format!("/proc/self/fd/{}/", folder.as_raw_fd());
    match (fstat(folder), rustix::fs::stat(dir.as_str())) {
        (Ok(by_handle), Ok(by_path)) => {
            by_handle.st_dev == by_path.st_dev && by_handle.st_ino == by_path.st_ino
        }
        _ => false,
    }
}

/// Starts listening on `place`.
pub(crate) fn listen(place: &ListenPlace<'_>) -> Answer<Listener> {
    let name = fs_core_value::CheckedName::as_str(place.name()).to_owned();
    let folder = place
        .folder()
        .handle()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| refused(RefusedReason::Unlookable))?;
    // a name that ends in `.lock` could be the lock file of another name
    if std::path::Path::new(&name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lock"))
    {
        return Err(refused(RefusedReason::NotAName));
    }
    let path = format!("/proc/self/fd/{}/{name}", folder.as_raw_fd());
    if path.len() > SUN_PATH_MAX {
        return Err(refused(RefusedReason::TooLarge));
    }
    let lock = take_lock(&folder, &name)?;
    clear_stale(&folder, &name, &path)?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| refused(RefusedReason::Unlookable))?;
    let address =
        SocketAddrUnix::new(path.as_str()).map_err(|_| refused(RefusedReason::TooLarge))?;
    bind(&socket, &address).map_err(|_| refused(RefusedReason::Unlookable))?;
    // From here the socket exists: a failure must take it away again (the guard does it while the lock is still held).
    let guard = Pending {
        folder: &folder,
        name: &name,
        armed: true,
    };
    rustix::fs::chmodat(
        &folder,
        name.as_str(),
        Mode::from_raw_mode(0o600),
        AtFlags::empty(),
    )
    .map_err(|_| refused(RefusedReason::Unlookable))?;
    if !same_folder(&folder) {
        return Err(refused(RefusedReason::NotPrivate));
    }
    listen_on(&socket, 128).map_err(|_| refused(RefusedReason::Unlookable))?;
    let socket = UnixListener::from(socket);
    socket
        .set_nonblocking(true)
        .map_err(|_| refused(RefusedReason::Unlookable))?;
    guard.disarm();
    Ok(Listener::new(Box::new(UnixListening {
        socket,
        folder,
        name,
        _lock: lock,
    })))
}

/// A socket that was bound but not yet handed out: removed again when a later step fails.
struct Pending<'a> {
    folder: &'a OwnedFd,
    name: &'a str,
    armed: bool,
}

impl Pending<'_> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat(self.folder, self.name, AtFlags::empty());
        }
    }
}

/// Connects to the listener below `place` and checks WHO owns the other end before the first byte: the peer credentials of the connected socket
/// must be this user, else the connection is dropped without a byte. The socket is reached through the open folder handle
/// (`/proc/self/fd/<folder>/<name>`), as in [`listen`].
///
/// Honest limit: the connect itself is not time-bound (a listener of this user that never accepts keeps it waiting until the kernel's backlog
/// answers); the caller runs it where waiting is allowed, and a bounded connect is a card. The returned link carries no facts of the server (the
/// facts of the listener's side are read with `peer_of`).
pub(crate) fn connect(place: &ListenPlace<'_>) -> Answer<Link> {
    let name = fs_core_value::CheckedName::as_str(place.name()).to_owned();
    let folder = place
        .folder()
        .handle()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| refused(RefusedReason::Unlookable))?;
    let path = format!("/proc/self/fd/{}/{name}", folder.as_raw_fd());
    if path.len() > SUN_PATH_MAX {
        return Err(refused(RefusedReason::TooLarge));
    }
    match statat(&folder, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(facts) if FileType::from_raw_mode(facts.st_mode) != FileType::Socket => {
            return Err(refused(RefusedReason::WrongKind));
        }
        // The entry itself must belong to this user, before any connect: a socket another user put there is not ours.
        Ok(facts) if facts.st_uid != rustix::process::geteuid().as_raw() => {
            return Err(refused(RefusedReason::NotTrusted));
        }
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return Err(refused(RefusedReason::Gone)),
        Err(_) => return Err(refused(RefusedReason::Unlookable)),
    }
    let stream = UnixStream::connect(&path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => refused(RefusedReason::Gone),
        _ => refused(RefusedReason::Unlookable),
    })?;
    let cred = rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|_| refused(RefusedReason::Unlookable))?;
    if cred.uid != rustix::process::geteuid() {
        return Err(refused(RefusedReason::NotTrusted));
    }
    Ok(Link::new(Box::new(UnixLink(stream))))
}
