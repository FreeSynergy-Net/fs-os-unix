//! The output folder of the Unix families: where a build puts a tree of files so that nothing can be swapped under it.
//!
//! Pattern: Guard over open handles - the PARENT of the folder is opened once; the folder is made and opened below that handle
//! (`mkdirat`, `openat` with `O_NOFOLLOW`), so the name is never looked up by path again; the folder must be EMPTY on the open handle on
//! every open, whether it was made or was there (a name swapped for another folder between two steps is refused). Every folder and file
//! below is made relative to the handle of the folder above (files with `O_EXCL`). A sink that is dropped without `finish` removes
//! what it wrote through the handle, and the folder it made through the parent handle, after it has compared the identity (device and
//! inode) of the name with the folder it opened. An EMPTY folder swapped in before the open is still taken (a trusted-path case, not this part's). The way TO the folder is the job of the trusted path rule when the place matters.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use fs_os_contract::sealed::Sealed;
use fs_os_contract::{Answer, OutputSink, Refusal, RefusedReason};

/// The deepest folder nesting below the output folder.
const MAX_DEPTH: usize = 32;

/// The longest name, in bytes (the limit of the common file systems).
const MAX_NAME: usize = 255;

fn refused<T>(reason: RefusedReason) -> Answer<T> {
    Err(Refusal::Refused(reason))
}

/// The folder (or the thing) `name` below `dir`, opened as a folder without following a link.
fn open_folder_at(dir: &impl AsFd, name: &std::ffi::OsStr) -> Answer<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            let kind = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
                .map(|s| FileType::from_raw_mode(s.st_mode));
            refused(if kind == Ok(FileType::Symlink) {
                RefusedReason::SymbolicLink
            } else {
                RefusedReason::WrongKind
            })
        }
        Err(_) => refused(RefusedReason::Unwritable),
    }
}

/// Whether the open folder holds nothing.
fn is_empty(dir: &OwnedFd) -> Answer<bool> {
    let entries = Dir::read_from(dir).map_err(|_| Refusal::Refused(RefusedReason::Unwritable))?;
    for entry in entries {
        let entry = entry.map_err(|_| Refusal::Refused(RefusedReason::Unwritable))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The output folder: new or empty, written only through its handle.
pub(crate) struct UnixSink {
    parent: OwnedFd,
    name: std::ffi::OsString,
    root: OwnedFd,
    identity: rustix::fs::Stat,
    made: bool,
    done: bool,
    /// The entries this sink made (path of names below the root, and whether it is a folder), in the order made: a rollback removes only these.
    created: Vec<(Vec<std::ffi::OsString>, bool)>,
}

impl Sealed for UnixSink {}

/// Opens the folder at `path`: made when it is not there, used when it is there and EMPTY.
pub(crate) fn open_output(path: &Path) -> Answer<UnixSink> {
    let name = path
        .file_name()
        .filter(|n| !n.is_empty() && n.len() <= MAX_NAME && !n.as_bytes().contains(&0))
        .ok_or(Refusal::Refused(RefusedReason::NotAName))?
        .to_os_string();
    let parent_path = path.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = rustix::fs::openat(
        CWD,
        parent_path.unwrap_or_else(|| Path::new(".")),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Refusal::Refused(RefusedReason::Unwritable))?;
    let made = match rustix::fs::mkdirat(&parent, name.as_os_str(), Mode::from_raw_mode(0o755)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(_) => return refused(RefusedReason::Unwritable),
    };
    let root = open_folder_at(&parent, &name)?;
    let stat = rustix::fs::fstat(&root).map_err(|_| Refusal::Refused(RefusedReason::Unwritable))?;
    let mut sink = UnixSink {
        parent,
        name,
        root,
        identity: stat,
        made,
        done: false,
        created: Vec::new(),
    };
    // judged on the open handle EVERY time: a folder swapped in under the name we made holds something we did not put there.
    // Until the folder is judged empty it is NOT ours to clear: a failed look (`?`) or a refusal drops the sink without removing anything.
    sink.done = true;
    if !is_empty(&sink.root)? {
        return refused(RefusedReason::NotEmpty);
    }
    sink.done = false;
    Ok(sink)
}

/// The plain names of a relative path: no root, no `.`, no `..`, no empty part, no NUL, each at most [`MAX_NAME`] bytes.
fn plain_names(relative: &Path) -> Answer<Vec<std::ffi::OsString>> {
    let mut names = Vec::new();
    for part in relative.components() {
        match part {
            std::path::Component::Normal(name) => {
                let bytes = name.as_bytes();
                if bytes.is_empty() || bytes.len() > MAX_NAME || bytes.contains(&0) {
                    return refused(RefusedReason::NotAName);
                }
                names.push(name.to_os_string());
            }
            _ => return refused(RefusedReason::NotAName),
        }
    }
    if names.is_empty() || relative.as_os_str().is_empty() {
        return refused(RefusedReason::NotAName);
    }
    if names.len() > MAX_DEPTH {
        return refused(RefusedReason::TooDeep);
    }
    Ok(names)
}

impl OutputSink for UnixSink {
    fn write_file(&mut self, relative: &Path, bytes: &[u8]) -> Answer<()> {
        let names = plain_names(relative)?;
        let (file_name, folders) = names
            .split_last()
            .ok_or(Refusal::Refused(RefusedReason::NotAName))?;
        let mut here: Option<OwnedFd> = None;
        for (depth, name) in folders.iter().enumerate() {
            let dir = here.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
            match rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o755)) {
                Ok(()) => self.created.push((folders[..=depth].to_vec(), true)),
                Err(Errno::EXIST) => {}
                Err(_) => return refused(RefusedReason::Unwritable),
            }
            let next = open_folder_at(&dir, name)?;
            here = Some(next);
        }
        let dir = here.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd =
            rustix::fs::openat(dir, file_name, flags, Mode::from_raw_mode(0o644)).map_err(|e| {
                Refusal::Refused(if e == Errno::EXIST {
                    RefusedReason::AlreadyThere
                } else {
                    RefusedReason::Unwritable
                })
            })?;
        // recorded at once: a failed write removes the file too
        self.created.push((names.clone(), false));
        let mut file = File::from(fd);
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| Refusal::Refused(RefusedReason::Unwritable))
    }

    fn finish(mut self: Box<Self>) {
        self.done = true;
    }
}

impl UnixSink {
    /// Removes what this sink made, newest first, by handle (a name is never looked up through a link); what another process put there
    /// stays, and so does a folder that is not empty then.
    fn roll_back(&self) {
        for (path, is_folder) in self.created.iter().rev() {
            let Some((last, folders)) = path.split_last() else {
                continue;
            };
            let mut here: Option<OwnedFd> = None;
            let mut reached = true;
            for name in folders {
                let dir = here.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
                match open_folder_at(&dir, name) {
                    Ok(next) => here = Some(next),
                    Err(_) => {
                        reached = false;
                        break;
                    }
                }
            }
            if reached {
                let dir = here.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
                let flags = if *is_folder {
                    AtFlags::REMOVEDIR
                } else {
                    AtFlags::empty()
                };
                let _ = rustix::fs::unlinkat(dir, last.as_os_str(), flags);
            }
        }
    }

    /// Whether the name below the parent is still the folder that was opened.
    fn name_is_ours(&self) -> bool {
        rustix::fs::statat(
            &self.parent,
            self.name.as_os_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .is_ok_and(|s| s.st_dev == self.identity.st_dev && s.st_ino == self.identity.st_ino)
    }
}

impl Drop for UnixSink {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.roll_back();
        // the folder it made goes through the parent handle, and only when the name is still the folder that was opened
        if self.made && self.name_is_ours() {
            let _ = rustix::fs::unlinkat(&self.parent, self.name.as_os_str(), AtFlags::REMOVEDIR);
        }
    }
}
