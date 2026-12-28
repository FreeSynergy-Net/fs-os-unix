//! A file of the person passed into an output (a picture, a download) under rules that no name can talk around.
//!
//! Pattern: Guard over an open handle - the file is opened ONCE without following a link and without blocking, and every question (is it
//! a regular file, how many names has it, how big is it) is asked of that open handle. A link, a device, a pipe, a folder, a hard link (a
//! second name of a file somewhere else) and a file over the limit are refused; the bytes are read through the handle, at most the limit
//! plus one, so a file that grew meanwhile is refused too. The way to the file is the caller's rule.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use rustix::fs::{CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

use fs_os_contract::{Answer, PassedFile, Refusal, RefusedReason};

fn refused<T>(reason: RefusedReason) -> Answer<T> {
    Err(Refusal::Refused(reason))
}

/// Opens and reads the regular file at `path`: one name only, at most `limit` bytes.
pub(crate) fn read_passed_file(path: &Path, limit: u64) -> Answer<PassedFile> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(CWD, path, flags, Mode::empty()).map_err(|e| {
        Refusal::Refused(if e == Errno::LOOP {
            RefusedReason::SymbolicLink
        } else {
            RefusedReason::Unlookable
        })
    })?;
    let stat = rustix::fs::fstat(&fd).map_err(|_| Refusal::Refused(RefusedReason::Unlookable))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return refused(RefusedReason::WrongKind);
    }
    if stat.st_nlink > 1 {
        return refused(RefusedReason::TooManyLinks);
    }
    if u64::try_from(stat.st_size).map_or(true, |size| size > limit) {
        return refused(RefusedReason::TooLarge);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Refused(RefusedReason::Unlookable))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > limit) {
        return refused(RefusedReason::TooLarge);
    }
    Ok(PassedFile::new(bytes))
}
