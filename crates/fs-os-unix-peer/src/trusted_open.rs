//! One open handle judged by the kind of install: the file or folder of a module, below a folder that was judged.
//!
//! Pattern: Specification over a handle - owner by the kind of install (root for a packaged one, this user for an unpackaged one),
//! no write for group or others, no setuid or setgid bit on a file, and the kind. [`open_in_folder`] takes the [`TrustedFacts`] of
//! the folder above, so no caller can judge a file below a folder that nobody judged; the single-handle judge is crate-private.

use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{FileType, Mode, OFlags};

use crate::trusted_path::{Target, TrustedFacts, TrustedPathRefusal, refusal_of_open};

pub use fs_os_contract::Install;

/// Judges ONE open handle (a folder or a file that the caller opened without following a link): its owner by the kind of install, no
/// write for group or others, no setuid or setgid bit on a file, and the kind `target`. It walks nothing, so it is crate-private: the
/// only callers are [`open_in_folder`] and the module folder check, which hold the judged folder above.
///
/// # Errors
/// `WrongOwner` (a third owner, or root for an unpackaged one), `Writable`, `NotTheTarget`, `Unreadable`.
pub(crate) fn judge_open(
    handle: BorrowedFd<'_>,
    install: Install,
    target: Target,
) -> Result<(), TrustedPathRefusal> {
    let stat = rustix::fs::fstat(handle).map_err(|_| TrustedPathRefusal::Unreadable)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
        return Err(TrustedPathRefusal::Symlink);
    }
    let me = rustix::process::geteuid().as_raw();
    let owner = match install {
        Install::Packaged => 0,
        Install::Unpackaged => me,
    };
    if stat.st_uid != owner {
        return Err(TrustedPathRefusal::WrongOwner);
    }
    #[allow(clippy::unnecessary_cast)] // the width of the mode differs by system
    if stat.st_mode as u32 & 0o022 != 0 {
        return Err(TrustedPathRefusal::Writable);
    }
    let kind = FileType::from_raw_mode(stat.st_mode);
    let expected = match target {
        Target::Folder => FileType::Directory,
        Target::RegularFile => FileType::RegularFile,
    };
    // a file that starts as root or as another group when it is run: never trusted as a module or program file
    #[allow(clippy::unnecessary_cast)] // the width of the mode differs by system
    if target == Target::RegularFile && stat.st_mode as u32 & 0o6000 != 0 {
        return Err(TrustedPathRefusal::SpecialBits);
    }
    if kind != expected {
        return Err(TrustedPathRefusal::NotTheTarget);
    }
    Ok(())
}

/// Opens `name` (ONE plain name) in the judged `folder` without following a link and judges the handle by the kind of `install`
/// (owner, no group or other write, no setuid or setgid bit on a file, the kind `target`). The folder above is a [`TrustedFacts`], so
/// no caller can judge a file below a folder that nobody judged. The result is the handle: read or run through it.
///
/// # Errors
/// `NotAName`, `Unreadable` (missing), `Symlink`, `WrongOwner`, `Writable`, `SpecialBits`, `NotTheTarget`.
pub fn open_in_folder(
    folder: &TrustedFacts,
    name: &std::ffi::OsStr,
    install: Install,
    target: Target,
) -> Result<OwnedFd, TrustedPathRefusal> {
    let mut parts = Path::new(name).components();
    let plain =
        matches!(parts.next(), Some(Component::Normal(n)) if n == name) && parts.next().is_none();
    if !plain {
        return Err(TrustedPathRefusal::NotAName);
    }
    let flags = if target == Target::Folder {
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else {
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC
    };
    let handle = rustix::fs::openat(folder.handle(), name, flags, Mode::empty())
        .map_err(|e| refusal_of_open(folder.handle(), name, e))?;
    judge_open(handle.as_fd(), install, target)?;
    Ok(handle)
}

/// Opens a judged handle for READING. Every handle of this crate is an `O_PATH` handle: it names the file but cannot be read. The
/// content is read by re-opening `/proc/self/fd/<n>` of THIS process (the open follows that link to the judged inode, never to a
/// path), never by the path again. On a system without `/proc/self/fd` (not Linux or Android) this refuses: the caller fails closed.
///
/// # Errors
/// `Unreadable`: no such way on this system, or the file cannot be opened for reading.
pub fn reopen_for_read(handle: BorrowedFd<'_>) -> Result<File, TrustedPathRefusal> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return Err(TrustedPathRefusal::Unreadable);
    }
    let path = format!("/proc/self/fd/{}", handle.as_raw_fd());
    let fd = rustix::fs::open(
        path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| TrustedPathRefusal::Unreadable)?;
    Ok(File::from(fd))
}
