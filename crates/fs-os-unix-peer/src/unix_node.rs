//! The `unix` node: the shared POSIX parts that every Unix family answers the same way.
//!
//! Pattern: Adapter + Composite - the node owns no logic of its own: each part calls the handle-based check of its module and maps
//! the refusal to a coded one (`RefusedReason`). `linux` and `apple` wrap this node and override only what is theirs. Only what is
//! portable across the Unix families lives here: the private folder, the key file and the kind of link.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};

use crate::key_sweep::{NAME_MAX, PARTIAL, sweep};
use crate::private_dir::{PrivateDirRefusal, open_private_dir};
use fs_core_os::sealed::Sealed;
use fs_core_os::{Answer, Refusal, RefusedReason};
use fs_core_os::{
    FolderOwner, KeyFilePart, LinkKind, LinkPart, OutputFolder, OutputFolderPart, PassedFile,
    PrivateFolder, PrivateFolderPart,
};

/// The most bytes a key file may hold.
const KEY_FILE_MAX: usize = 64 * 1024;

/// The shared POSIX node.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnixNode;

impl Sealed for UnixNode {}

fn refused(reason: RefusedReason) -> Refusal {
    Refusal::Refused(reason)
}

impl PrivateFolderPart for UnixNode {
    fn open_private(&self, folder: &Path, owner: &FolderOwner) -> Answer<PrivateFolder> {
        let uid = match owner {
            FolderOwner::ThisUser => rustix::process::geteuid().as_raw(),
            // an account of another family (a Windows SID) is no unix owner
            FolderOwner::Account(account) => account
                .unix_uid()
                .ok_or_else(|| refused(RefusedReason::WrongKind))?,
            // a future kind of owner this family cannot judge
            _ => return Err(refused(RefusedReason::WrongKind)),
        };
        open_private_dir(folder, uid)
            .map(PrivateFolder::new)
            .map_err(|refusal| {
                refused(match refusal {
                    // a folder that is not there is `Gone` (a caller can tell "nothing there" from "cannot look"; the same fact a stat of the
                    // path already tells this process); every other unreadable cause stays `Unlookable`
                    PrivateDirRefusal::Unreadable(std::io::ErrorKind::NotFound) => {
                        RefusedReason::Gone
                    }
                    PrivateDirRefusal::Unreadable(_) => RefusedReason::Unlookable,
                    PrivateDirRefusal::NotAFolder => RefusedReason::WrongKind,
                    PrivateDirRefusal::OtherOwner => RefusedReason::NotOwner,
                    _ => RefusedReason::NotPrivate,
                })
            })
    }
}

impl OutputFolderPart for UnixNode {
    fn open_output(&self, path: &Path) -> Answer<OutputFolder> {
        crate::output_folder::open_output(path).map(|sink| OutputFolder::new(Box::new(sink)))
    }

    fn read_passed_file(&self, path: &Path, limit: u64) -> Answer<PassedFile> {
        crate::passed_file::read_passed_file(path, limit)
    }
}

/// The name must be ONE plain name: no separator, no NUL, never `.` or `..`.
fn plain_name(name: &OsStr) -> Answer<()> {
    let mut parts = Path::new(name).components();
    let plain = !name.as_encoded_bytes().contains(&0)
        && matches!(parts.next(), Some(std::path::Component::Normal(one)) if one == name)
        && parts.next().is_none();
    if plain {
        Ok(())
    } else {
        Err(refused(RefusedReason::NotTrusted))
    }
}

/// Writes `bytes` to the new file `temp`, flushes it, then gives it the final `name` by `linkat` (atomic; a taken name, also a link,
/// is `EEXIST`). The caller removes `temp`.
fn make_key(folder: &PrivateFolder, temp: &OsStr, name: &OsStr, bytes: &[u8]) -> Answer<()> {
    let handle = rustix::fs::openat(
        folder.handle(),
        temp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| refused(RefusedReason::Unlookable))?;
    // the mode is set exactly (the umask can only narrow it, never widen it, but a key is 0600 and nothing else)
    rustix::fs::fchmod(&handle, Mode::RUSR | Mode::WUSR)
        .map_err(|_| refused(RefusedReason::Unlookable))?;
    let mut file = File::from(handle);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| refused(RefusedReason::Unlookable))?;
    rustix::fs::linkat(
        folder.handle(),
        temp,
        folder.handle(),
        name,
        rustix::fs::AtFlags::empty(),
    )
    .map_err(|error| {
        refused(if error == rustix::io::Errno::EXIST {
            RefusedReason::AlreadyThere
        } else {
            RefusedReason::Unlookable
        })
    })
}

impl KeyFilePart for UnixNode {
    fn write_key(&self, folder: &PrivateFolder, name: &OsStr, bytes: &[u8]) -> Answer<()> {
        plain_name(name)?;
        sweep(folder, name);
        if bytes.is_empty() || bytes.len() > KEY_FILE_MAX || name.len() > NAME_MAX {
            return Err(refused(RefusedReason::TooLarge));
        }
        let mut suffix = [0_u8; 8];
        crate::random(&mut suffix)?;
        // a temporary name in the same folder: the final name never holds half a key, and a leftover temp is never a key
        let temp = format!(
            "{}{PARTIAL}{:016x}",
            name.to_string_lossy(),
            u64::from_ne_bytes(suffix)
        );
        let result = make_key(folder, OsStr::new(&temp), name, bytes);
        // the temp name is gone on every path (after a good link it is a second name of the same file)
        let _ = rustix::fs::unlinkat(folder.handle(), temp.as_str(), rustix::fs::AtFlags::empty());
        match result {
            Ok(()) => rustix::fs::fsync(folder.handle()).map_err(|_| {
                // the name could not be made durable: do not keep a key whose existence is unsure
                let _ = rustix::fs::unlinkat(folder.handle(), name, rustix::fs::AtFlags::empty());
                refused(RefusedReason::Unlookable)
            }),
            Err(refusal) => Err(refusal),
        }
    }

    fn read_key(&self, folder: &PrivateFolder, name: &OsStr) -> Answer<Vec<u8>> {
        plain_name(name)?;
        // a crash between the link and the removal of the temporary name leaves two links: sweep that state before the check
        sweep(folder, name);
        let handle = rustix::fs::openat(
            folder.handle(),
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| {
            // a name that is not there is `Gone` (a store can tell "no such key" from "cannot look"); every other cause is `Unlookable`
            refused(if error == rustix::io::Errno::NOENT {
                RefusedReason::Gone
            } else {
                RefusedReason::Unlookable
            })
        })?;
        let status = rustix::fs::fstat(&handle).map_err(|_| refused(RefusedReason::Unlookable))?;
        if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
            return Err(refused(RefusedReason::WrongKind));
        }
        if status.st_uid != rustix::process::geteuid().as_raw() {
            return Err(refused(RefusedReason::NotOwner));
        }
        if status.st_mode & 0o077 != 0 {
            return Err(refused(RefusedReason::NotPrivate));
        }
        if status.st_nlink != 1 {
            return Err(refused(RefusedReason::TooManyLinks));
        }
        let mut bytes = Vec::new();
        File::from(handle)
            .take(KEY_FILE_MAX as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| refused(RefusedReason::Unlookable))?;
        if bytes.len() > KEY_FILE_MAX {
            return Err(refused(RefusedReason::TooLarge));
        }
        Ok(bytes)
    }
}

impl LinkPart for UnixNode {
    fn kind(&self) -> Answer<LinkKind> {
        Ok(LinkKind::LocalStream)
    }

    /// Linux and Android name a folder through its open handle (`/proc/self/fd`); the apple nodes answer away until they have their own way.
    fn listen(&self, place: &fs_core_os::ListenPlace<'_>) -> Answer<fs_core_os::Listener> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            crate::listen_unix::listen(place)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = place;
            Err(fs_core_os::Refusal::Away(
                fs_core_os::AwayReason::NotAnswered,
            ))
        }
    }

    /// The other side of `listen`, on the same ways: the owner of the other end is checked before the first byte.
    fn connect(&self, place: &fs_core_os::ListenPlace<'_>) -> Answer<fs_core_os::Link> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            crate::listen_unix::connect(place)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = place;
            Err(fs_core_os::Refusal::Away(
                fs_core_os::AwayReason::NotAnswered,
            ))
        }
    }
}
