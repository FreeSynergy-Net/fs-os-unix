//! The numeric group of a service, read BY NAME from `/etc/group` through a judged handle.
//!
//! Pattern: Lookup by name - the caller never hands in a number: the group name is the one the spec derived (`fs-<module>`), the file
//! is root's `/etc/group` judged by handle (root owns every part of the way, nobody else can write it, no link), and the answer is
//! refused for group 0 (a secret file must never go to root's group by a lookup mistake) and for a name that is not in the file.

use std::io::Read;
use std::path::Path;

use crate::service_spec::ServiceSpec;
use crate::service_write::WriteError;
use crate::trusted_floor::Floor;
use crate::trusted_path::{Target, check_trusted_path};

/// The most bytes read of `/etc/group`.
const GROUP_FILE_MAX: u64 = 1024 * 1024;

/// The group id of `name` in the text of a group file, `None` when the name is not there or the line is not well formed.
#[must_use]
pub(crate) fn gid_in(text: &str, name: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let mut part = line.split(':');
        let (found, _password, gid) = (part.next()?, part.next()?, part.next()?);
        (found == name).then(|| gid.parse::<u32>().ok()).flatten()
    })
}

/// The group id of the service group `name`, read from `/etc/group`.
///
/// # Errors
/// [`WriteError::UnknownGroup`] when the file is not trusted, the name is not in it, or the group is root's (0).
pub(crate) fn group_id(name: &str) -> Result<u32, WriteError> {
    let floor = Floor::root_state_at(Path::new("/etc")).map_err(WriteError::Anchor)?;
    let facts = check_trusted_path(Path::new("/etc/group"), &floor, Target::RegularFile)
        .map_err(WriteError::Folder)?;
    let mut text = String::new();
    std::fs::File::from(facts.into_handle())
        .take(GROUP_FILE_MAX)
        .read_to_string(&mut text)
        .map_err(|_| WriteError::Io)?;
    match gid_in(&text, name) {
        Some(gid) if gid != 0 => Ok(gid),
        _ => Err(WriteError::UnknownGroup),
    }
}

/// The group of a service, only ever the group a [`ServiceSpec`] derived (`fs-<module>`): no other name and no number can be given.
///
/// A caller cannot make one from a name or a number:
/// ```compile_fail
/// let _ = fs_os_unix_peer::ServiceGroup("wheel".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceGroup(String);

impl ServiceGroup {
    /// The group of the service the spec describes.
    #[must_use]
    pub fn of(spec: &ServiceSpec) -> Self {
        Self(spec.group().to_owned())
    }

    /// The name of the group.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}
