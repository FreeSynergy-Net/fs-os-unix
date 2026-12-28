//! The checked writer of a service file: the folder is judged by an open handle, the file is made by name below that handle.
//!
//! Pattern: Capability by handle - the folder of the file must be a folder of `/etc` that root owns on every part of its way, that
//! nobody else can write and that is no link ([`check_trusted_path`] with the floor of root's state at `/etc`); the file is made
//! with `O_EXCL|O_NOFOLLOW` as a temporary name BELOW the judged handle and moved over its final name with one `renameat`, so a
//! reader sees the old or the new file, never half, and a link in place of the final name is replaced, never followed. The path is
//! never used twice. A text without vault references carries no secret and is made 0644; a config that lists vault references gets its
//! secrets later, so it is made 0640, owned by root with the group of the service (`fchown` and `fchmod` on the temporary file BEFORE
//! the rename), so no secret is ever in a file that anybody can read.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags};

use crate::service_group::{ServiceGroup, group_id};
use crate::service_render::Rendered;
use crate::service_spec::{ServiceSpec, is_plain_path};
use crate::trusted_floor::{Floor, FloorRefusal};
use crate::trusted_path::{Target, TrustedPathRefusal, check_trusted_path};

/// The most bytes of one service file.
pub const FILE_MAX: usize = 64 * 1024;

/// The place all service files lie below.
const ANCHOR: &str = "/etc";

/// Who may read the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileMode {
    /// 0644, owned by whoever writes (root): a text without a secret.
    Public,
    /// 0640, owned by root, group of the service: a file the vault fills with secrets. The group is the one the spec derived; its
    /// number is read from root's group file inside the writer, never given by a caller.
    Secret(ServiceGroup),
}

/// The owner the temporary file gets: made only inside this module from a resolved group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// 0644, whoever writes.
    Public,
    /// 0640, root and this group number.
    Group(u32),
}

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
    /// A text with a `${vault:` placeholder was offered with the public mode: it would go out readable by everybody.
    SecretInPublic,
    /// The group of the service is not in root's group file, or it is root's own group.
    UnknownGroup,
    /// The file could not be made, written or moved into place.
    Io,
}

/// Writes `text` to the file `path` (below `/etc`), judging its folder first.
///
/// # Errors
/// [`WriteError`] names the first rule that does not hold; nothing is left behind on a failure.
pub fn write_service_file(path: &str, text: &str, mode: &FileMode) -> Result<(), WriteError> {
    if text.is_empty() || text.len() > FILE_MAX || text.contains('\0') {
        return Err(WriteError::NotAText);
    }
    if *mode == FileMode::Public && text.contains("${vault:") {
        return Err(WriteError::SecretInPublic);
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
    let owner = match mode {
        FileMode::Public => Owner::Public,
        FileMode::Secret(group) => Owner::Group(group_id(group.name())?),
    };
    write_below(facts.handle(), name, text, owner)
}

/// Writes a rendered config to the place the spec names: 0640 root:group of the spec when it lists vault references, 0644 when it does
/// not. The group is the one the spec derived (`fs-<module>`), its number is read from root's group file; the group of root is refused.
///
/// # Errors
/// [`WriteError`] as [`write_service_file`]; [`WriteError::NotAPath`] when `path` is not the config path of the spec;
/// [`WriteError::UnknownGroup`] when the group cannot be resolved.
pub fn write_config(path: &str, rendered: &Rendered, spec: &ServiceSpec) -> Result<(), WriteError> {
    if path != spec.config_path() {
        return Err(WriteError::NotAPath);
    }
    let mode = if rendered.vault_refs.is_empty() {
        FileMode::Public
    } else {
        FileMode::Secret(ServiceGroup::of(spec))
    };
    write_service_file(path, &rendered.text, &mode)
}

/// Makes `name` below the judged `folder` handle: a temporary file, written and synced, then moved over the final name.
pub(crate) fn write_below(
    folder: BorrowedFd<'_>,
    name: &str,
    text: &str,
    owner: Owner,
) -> Result<(), WriteError> {
    let temporary = format!(".{name}.fsnew");
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(
        folder,
        temporary.as_str(),
        flags,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| WriteError::Io)?;
    let mut file = std::fs::File::from(fd);
    let written = set_owner_and_mode(&file, owner)
        .and_then(|()| file.write_all(text.as_bytes()).map_err(|_| WriteError::Io))
        .and_then(|()| file.sync_all().map_err(|_| WriteError::Io));
    let moved = written.and_then(|()| {
        rustix::fs::renameat(folder, temporary.as_str(), folder, name).map_err(|_| WriteError::Io)
    });
    if moved.is_err() {
        let _ = rustix::fs::unlinkat(folder.as_fd(), temporary.as_str(), AtFlags::empty());
    }
    moved
}

/// Sets the owner and the mode on the open temporary file, BEFORE a byte of the text is written and before the rename.
fn set_owner_and_mode(file: &std::fs::File, owner: Owner) -> Result<(), WriteError> {
    let bits = match owner {
        Owner::Public => 0o644,
        Owner::Group(gid) => {
            rustix::fs::fchown(
                file,
                Some(rustix::fs::Uid::ROOT),
                Some(rustix::fs::Gid::from_raw(gid)),
            )
            .map_err(|_| WriteError::Io)?;
            0o640
        }
    };
    rustix::fs::fchmod(file, Mode::from_raw_mode(bits)).map_err(|_| WriteError::Io)
}
