//! The leftover temporary name of a key file.
//!
//! Pattern: Specification as a function - `write_key` makes a key under a temporary name `<name>.partial-<16 hex>` and links it to
//! `<name>`; a crash between the link and the removal of the temporary name leaves the key with two links, which `read_key` refuses
//! for good. The sweep removes exactly that state: a name of the form `<name>.partial-<16 lower-case hex>` in the same folder that is
//! the SAME file as `<name>` (same device and inode) and has exactly two links. Everything else is left alone: a temporary name of a
//! write that is still running (the final name does not exist yet or is another file), a name of another shape, a name that is no
//! regular file. It works through the handle of the private folder and follows no link.

use std::ffi::OsStr;

use rustix::fs::{AtFlags, Dir, FileType};

use fs_os_contract::PrivateFolder;

/// The marker between a key name and its temporary suffix.
pub(crate) const PARTIAL: &str = ".partial-";
/// The number of hex digits of the suffix.
pub(crate) const SUFFIX_DIGITS: usize = 16;
/// The longest key name: the temporary name (`name` + marker + suffix) must fit the 255 bytes of one name.
pub(crate) const NAME_MAX: usize = 255 - PARTIAL.len() - SUFFIX_DIGITS;

fn is_temporary_of(candidate: &str, name: &str) -> bool {
    candidate
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(PARTIAL))
        .is_some_and(|suffix| {
            suffix.len() == SUFFIX_DIGITS
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Removes the leftover temporary names of the key `name` that are a second link of the key itself. Best effort: a refusal on any
/// step leaves the name where it is (the caller's own check then speaks).
pub(crate) fn sweep(folder: &PrivateFolder, name: &OsStr) {
    let Some(name) = name.to_str() else { return };
    let Ok(final_status) = rustix::fs::statat(folder.handle(), name, AtFlags::SYMLINK_NOFOLLOW)
    else {
        return;
    };
    if FileType::from_raw_mode(final_status.st_mode) != FileType::RegularFile
        || final_status.st_nlink != 2
    {
        return;
    }
    let Ok(mut entries) = Dir::read_from(folder.handle()) else {
        return;
    };
    while let Some(Ok(entry)) = entries.next() {
        let Ok(candidate) = entry.file_name().to_str() else {
            continue;
        };
        if !is_temporary_of(candidate, name) {
            continue;
        }
        let Ok(status) = rustix::fs::statat(folder.handle(), candidate, AtFlags::SYMLINK_NOFOLLOW)
        else {
            continue;
        };
        if status.st_dev == final_status.st_dev && status.st_ino == final_status.st_ino {
            let _ = rustix::fs::unlinkat(folder.handle(), candidate, AtFlags::empty());
        }
    }
}
