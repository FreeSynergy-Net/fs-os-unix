//! The trusted path: nobody else can swap a part of the way to a folder or a file that is trusted (the folder of a key, the
//! folder of a module, a tool run as root).
//!
//! Pattern: Specification over an open walk - from the root, each part is opened relative to the handle of the one above it,
//! without following a link, and judged by `fstat` of THAT handle: owned as the [`Floor`] says (root only, or root and this user)
//! and not writable by group or others. The compiled rules (a never-trusted place, a link, a part others can write) cannot be
//! switched by a floor. A world-writable folder is accepted ONLY as an ancestor, ONLY with the sticky bit (like `/tmp`) and ONLY
//! on a person's floor: there nobody can replace an entry of another owner, and the next part is judged by its own owner anyway.
//! The target itself is never writable by others. Nothing is looked up twice by name: the result hands back the handle that was
//! judged, so the caller reads or runs THAT file and no second lookup by path can be swapped.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{FileType, Mode, OFlags};

pub use crate::trusted_floor::Floor;
use crate::trusted_floor::{NEVER, Owners};

/// What the path must lead to.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Target {
    /// A folder.
    Folder,
    /// A regular file.
    RegularFile,
}

/// Why a path is not trusted.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum TrustedPathRefusal {
    /// Not an absolute path in its plain form (no `.`, no `..`).
    NotAbsolute,
    /// The path lies below a place that is never trusted (`/tmp`, `/var/tmp`, `/dev`, `/proc`, `/sys`, `/run`).
    NeverTrusted,
    /// The path lies outside the anchors of the floor.
    OutsideFloor,
    /// A part of the way is a link (a link is never followed).
    Symlink,
    /// A part of the way is not owned by whom the floor allows.
    WrongOwner,
    /// Somebody else can write a part of the way, or swap what is in it.
    Writable,
    /// The end of the path is not what the target says (a folder, a regular file).
    NotTheTarget,
    /// A file has the setuid or setgid bit.
    SpecialBits,
    /// A name is not ONE plain name (a separator, a `.` part, empty).
    NotAName,
    /// A part cannot be opened or looked at, or is no folder.
    Unreadable,
}

impl std::fmt::Display for TrustedPathRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAbsolute => "not-absolute",
            Self::NeverTrusted => "never-trusted",
            Self::OutsideFloor => "outside-floor",
            Self::Symlink => "symlink",
            Self::WrongOwner => "wrong-owner",
            Self::Writable => "writable",
            Self::NotTheTarget => "not-the-target",
            Self::SpecialBits => "special-bits",
            Self::NotAName => "not-a-name",
            Self::Unreadable => "unreadable",
        })
    }
}

impl std::error::Error for TrustedPathRefusal {}

/// The facts of a trusted path: the OPEN handle that was judged (a path handle, no follow) and its device and inode. A caller reads
/// or runs through the handle (`/proc/self/fd/<n>`, `fexecve`/`execveat` where the system has it), never by the path again.
#[derive(Debug)]
pub struct TrustedFacts {
    handle: OwnedFd,
    device: u64,
    inode: u64,
}

impl TrustedFacts {
    /// Rebuilds the facts of a judged handle (crate-private: only the node does, from a `Judged` it handed out).
    pub(crate) fn from_parts(handle: OwnedFd, device: u64, inode: u64) -> Self {
        Self {
            handle,
            device,
            inode,
        }
    }

    /// The judged handle.
    #[must_use]
    pub fn handle(&self) -> BorrowedFd<'_> {
        self.handle.as_fd()
    }

    /// The handle, given away (to keep it for a later run).
    #[must_use]
    pub fn into_handle(self) -> OwnedFd {
        self.handle
    }

    /// The device of the judged file or folder.
    #[must_use]
    pub fn device(&self) -> u64 {
        self.device
    }

    /// The inode of the judged file or folder.
    #[must_use]
    pub fn inode(&self) -> u64 {
        self.inode
    }
}

/// The path `path` must be trusted for `target` under `floor`: every part from the root to the end is a folder (no link), owned as
/// the floor says and not writable by group or others (the sticky exception for an ancestor on a person's floor: see the module doc),
/// and the end is what `target` says.
///
/// # Errors
/// [`TrustedPathRefusal`] names the first rule that does not hold.
pub fn check_trusted_path(
    path: &Path,
    floor: &Floor,
    target: Target,
) -> Result<TrustedFacts, TrustedPathRefusal> {
    check_with(path, floor, target, rustix::process::geteuid().as_raw())
}

fn check_with(
    path: &Path,
    floor: &Floor,
    target: Target,
    me: u32,
) -> Result<TrustedFacts, TrustedPathRefusal> {
    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name),
            _ => return Err(TrustedPathRefusal::NotAbsolute),
        }
    }
    if !path.is_absolute() {
        return Err(TrustedPathRefusal::NotAbsolute);
    }
    if NEVER.iter().any(|never| path.starts_with(never)) {
        return Err(TrustedPathRefusal::NeverTrusted);
    }
    if !floor.holds(path) {
        return Err(TrustedPathRefusal::OutsideFloor);
    }
    let folder_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut current: OwnedFd = rustix::fs::open("/", folder_flags, Mode::empty())
        .map_err(|_| TrustedPathRefusal::Unreadable)?;
    let mut identity = judge_handle(&current, floor.owners, me, names.is_empty(), floor, None)?;
    for (index, name) in names.iter().enumerate() {
        let last = index + 1 == names.len();
        let flags = if last && target == Target::RegularFile {
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC
        } else {
            folder_flags
        };
        current = match rustix::fs::openat(&current, *name, flags, Mode::empty()) {
            Ok(next) => next,
            Err(e) => return Err(refusal_of_open(current.as_fd(), name, e)),
        };
        identity = judge_handle(&current, floor.owners, me, last, floor, Some(target))?;
    }
    Ok(TrustedFacts {
        handle: current,
        device: identity.0,
        inode: identity.1,
    })
}

/// What a failed open of one part is: a link (the system says `ELOOP`, or `ENOTDIR` for a link opened with `O_PATH`, so the part is
/// asked once more WITHOUT following it) or anything else unreadable.
pub(crate) fn refusal_of_open(
    above: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    e: rustix::io::Errno,
) -> TrustedPathRefusal {
    if e == rustix::io::Errno::LOOP {
        return TrustedPathRefusal::Symlink;
    }
    if e == rustix::io::Errno::NOTDIR {
        let kind = rustix::fs::statat(above, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| rustix::fs::FileType::from_raw_mode(stat.st_mode));
        if kind == Ok(rustix::fs::FileType::Symlink) {
            return TrustedPathRefusal::Symlink;
        }
    }
    TrustedPathRefusal::Unreadable
}

/// The device and inode of one judged part.
type Identity = (u64, u64);

fn judge_handle(
    handle: &OwnedFd,
    owners: Owners,
    me: u32,
    is_end: bool,
    floor: &Floor,
    target: Option<Target>,
) -> Result<Identity, TrustedPathRefusal> {
    let stat = rustix::fs::fstat(handle).map_err(|_| TrustedPathRefusal::Unreadable)?;
    #[allow(clippy::unnecessary_cast)] // the width of the mode differs by system
    let mode = stat.st_mode as u32;
    judge(stat.st_uid, mode, owners, me, is_end, floor.no_sticky())?;
    if is_end && target == Some(Target::RegularFile) {
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind != FileType::RegularFile {
            return Err(TrustedPathRefusal::NotTheTarget);
        }
    }
    #[allow(clippy::unnecessary_cast)] // the widths of device and inode differ by system
    Ok((stat.st_dev as u64, stat.st_ino as u64))
}

/// The rule for one part: its owner and its mode. The sticky exception is only for an ancestor and never on a floor of the system.
fn judge(
    uid: u32,
    mode: u32,
    owners: Owners,
    me: u32,
    is_end: bool,
    system: bool,
) -> Result<(), TrustedPathRefusal> {
    let owner_fine = uid == 0 || (owners == Owners::RootOrThisUser && uid == me);
    if !owner_fine {
        return Err(TrustedPathRefusal::WrongOwner);
    }
    if mode & 0o022 != 0 {
        let sticky = mode & 0o1000 != 0;
        if is_end || system || !sticky {
            return Err(TrustedPathRefusal::Writable);
        }
    }
    Ok(())
}
