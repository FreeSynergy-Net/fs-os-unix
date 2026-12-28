//! The check of a module folder: may this folder and the one file in it be opened, and by whom.
//!
//! Pattern: Specification over the trusted path - the module host CHOOSES (which folder, which file name, ambiguity between two
//! suffixes, bundled or system); this function only answers "may I open this" and returns the judged handles, so the host reads
//! the file through the handle and never opens the path again. A PACKAGED folder is judged under a floor of the system (root owns
//! the whole way); an UNPACKAGED folder runs as the person: the way is judged under the person's floor and the folder and the file
//! are owned by this user, not by root.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::Path;

use crate::trusted_open::{Install, judge_open, open_in_folder};
use crate::trusted_path::{Floor, Target, TrustedFacts, TrustedPathRefusal, check_trusted_path};

/// Why a module folder is not trusted.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum ModuleFolderRefusal {
    /// The way to the folder is not trusted.
    Folder(TrustedPathRefusal),
    /// The file name has a separator, a `.` part, or is empty: it must be ONE plain name.
    NotAName,
    /// The file is missing, is a link, or is no regular file.
    File,
    /// The file (or, unpackaged, the folder) is not owned as the case says, or others can write it.
    Owner,
    /// The file has the setuid or setgid bit.
    SpecialBits,
}

/// The judged folder and file of a module folder: read the file through `file`.
#[derive(Debug)]
pub struct ModuleFolderFacts {
    folder: TrustedFacts,
    file: OwnedFd,
}

impl ModuleFolderFacts {
    /// The judged folder and the judged file, taken apart.
    pub(crate) fn into_parts(self) -> (TrustedFacts, OwnedFd) {
        (self.folder, self.file)
    }

    #[cfg(test)]
    /// The judged file (a path handle: read it through `/proc/self/fd/<n>` or open it by that, never by the path).
    #[must_use]
    pub fn file(&self) -> &OwnedFd {
        &self.file
    }
}

/// The module folder `folder` and its file `file_name`, `packaged` or not. For a packaged folder `floor` must be a floor of the system
/// (its anchors below [`PACKAGED_MODULES`](crate::PACKAGED_MODULES)); for an unpackaged folder `floor` is [`Floor::person`]. The file
/// is a regular file with no setuid or setgid bit.
///
/// # Errors
/// [`ModuleFolderRefusal`] names the first rule that does not hold.
pub fn check_module_folder(
    folder: &Path,
    file_name: &OsStr,
    packaged: bool,
    floor: &Floor,
) -> Result<ModuleFolderFacts, ModuleFolderRefusal> {
    if packaged != floor.is_system() {
        return Err(ModuleFolderRefusal::Folder(TrustedPathRefusal::WrongOwner));
    }
    let install = if packaged {
        Install::Packaged
    } else {
        Install::Unpackaged
    };
    let facts =
        check_trusted_path(folder, floor, Target::Folder).map_err(ModuleFolderRefusal::Folder)?;
    // an unpackaged folder runs as the person: the folder itself is the person's (the way above may be root's)
    judge_open(facts.handle(), install, Target::Folder).map_err(ModuleFolderRefusal::Folder)?;
    let file =
        open_in_folder(&facts, file_name, install, Target::RegularFile).map_err(|refusal| {
            match refusal {
                TrustedPathRefusal::NotAName => ModuleFolderRefusal::NotAName,
                TrustedPathRefusal::WrongOwner | TrustedPathRefusal::Writable => {
                    ModuleFolderRefusal::Owner
                }
                TrustedPathRefusal::SpecialBits => ModuleFolderRefusal::SpecialBits,
                _ => ModuleFolderRefusal::File,
            }
        })?;
    Ok(ModuleFolderFacts {
        folder: facts,
        file,
    })
}
