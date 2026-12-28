//! The checked writer of a service file: the folder is judged by an open handle, the file is made by name below that handle.
//!
//! Pattern: Capability by handle - the folder of the file must be a folder of `/etc` that root owns on every part of its way, that
//! nobody else can write and that is no link ([`check_trusted_path`] with the floor of root's state at `/etc`); the file is made
//! with `O_EXCL|O_NOFOLLOW` as a temporary name BELOW the judged handle and moved over its final name with one `renameat`, so a
//! reader sees the old or the new file, never half, and a link in place of the final name is replaced, never followed. The path is
//! never used twice. The texts made by this crate carry no secret (vault placeholders stay placeholders), so the file mode is 0644.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags};

use crate::service_spec::is_plain_path;
use crate::trusted_floor::{Floor, FloorRefusal};
use crate::trusted_path::{Target, TrustedPathRefusal, check_trusted_path};

/// The most bytes of one service file.
pub const FILE_MAX: usize = 64 * 1024;

/// The place all service files lie below.
const ANCHOR: &str = "/etc";

/// Why a service file was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteError {
    /// The path is not an absolute, clean path of plain characters, or its file name is hidden, or the path is not below `/etc`.
    NotAPath,
    /// The text is empty, has a NUL byte or is longer than [`FILE_MAX`].
    NotAText,
    /// `/etc` is not trusted on this host (not root's, or others can write it).
    Anchor(FloorRefusal),
    /// The folder is not trusted: the first rule that does not hold.
    Folder(TrustedPathRefusal),
    /// The file could not be made, written or moved into place.
    Io,
}

/// Writes `text` to the file `path` (below `/etc`), judging its folder first.
///
/// # Errors
/// [`WriteError`] names the first rule that does not hold; nothing is left behind on a failure.
pub fn write_service_file(path: &str, text: &str) -> Result<(), WriteError> {
    if text.is_empty() || text.len() > FILE_MAX || text.contains('\0') {
        return Err(WriteError::NotAText);
    }
    if !is_plain_path(path) || !Path::new(path).starts_with(ANCHOR) {
        return Err(WriteError::NotAPath);
    }
    let path = Path::new(path);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.starts_with('.'))
        .ok_or(WriteError::NotAPath)?;
    let folder = path.parent().ok_or(WriteError::NotAPath)?;
    let floor = Floor::root_state_at(Path::new(ANCHOR)).map_err(WriteError::Anchor)?;
    let facts = check_trusted_path(folder, &floor, Target::Folder).map_err(WriteError::Folder)?;
    write_below(facts.handle(), name, text)
}

/// Makes `name` below the judged `folder` handle: a temporary file, written and synced, then moved over the final name.
pub(crate) fn write_below(
    folder: BorrowedFd<'_>,
    name: &str,
    text: &str,
) -> Result<(), WriteError> {
    let temporary = format!(".{name}.fsnew");
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(
        folder,
        temporary.as_str(),
        flags,
        Mode::from_raw_mode(0o644),
    )
    .map_err(|_| WriteError::Io)?;
    let mut file = std::fs::File::from(fd);
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| WriteError::Io);
    let moved = written.and_then(|()| {
        rustix::fs::renameat(folder, temporary.as_str(), folder, name).map_err(|_| WriteError::Io)
    });
    if moved.is_err() {
        let _ = rustix::fs::unlinkat(folder.as_fd(), temporary.as_str(), AtFlags::empty());
    }
    moved
}
