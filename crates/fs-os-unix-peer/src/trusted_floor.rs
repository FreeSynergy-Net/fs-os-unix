//! The floor of a trusted path: what a caller may NARROW, never widen.
//!
//! Pattern: Specification as data under compiled rules - the never-trusted places, the no-link rule and the not-writable-by-others
//! rule are compiled in `trusted_path` and cannot be switched by a floor. A floor only chooses WHO may own the way (root only, or
//! root and this user, with the sticky exception of an ancestor like `/tmp`'s kind) and, for a program run as root, WHERE its
//! anchors lie. [`Floor::system`] cuts every anchor against a compiled set of system folders (an anchor above or beside the set is
//! refused when the floor is made, never silently narrowed) and judges each anchor through a handle.

use std::path::{Component, Path, PathBuf};

use crate::trusted_path::{Target, TrustedPathRefusal, check_trusted_path};
use fs_os_contract::SYSTEM_DATA;

/// Places that are never trusted, whatever a floor says: where others put files, and the system's virtual folders. The person's
/// runtime folder lies below `/run` (so does `/run/media`); `/mnt` and `/media` show owner and mode as mount options, not as facts.
pub(crate) const NEVER: &[&str] = &[
    "/tmp", "/var/tmp", "/dev", "/proc", "/sys", "/run", "/mnt", "/media",
];

/// The compiled set a system floor's anchors must lie in: where a tool that is run as root may live, and the ONE place of
/// package-owned data ([`SYSTEM_DATA`]). Which program may run is decided by the closed list of the node, never by this set.
pub(crate) const SYSTEM_SET: &[&str] = &["/usr/bin", "/usr/sbin", "/usr/libexec", SYSTEM_DATA];

/// The one place of root's own state (stage folders and the like): below it every part is owned by root and closed to others. It is NOT in the
/// compiled set of system folders ([`SYSTEM_SET`]): a program is never trusted from here, only files and folders are judged.
pub(crate) const STATE_ANCHOR: &str = "/var/lib/freesynergy";

/// Who may own a part of the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owners {
    /// Root only (a path that leads to a program run as root).
    RootOnly,
    /// Root or this user (the key folder of the person, an unpackaged module folder).
    RootOrThisUser,
    /// Root only, in the place of root's own state ([`STATE_ANCHOR`]): the same strictness as the system, but never a place a tool is
    /// trusted from (it is no system floor).
    State,
    /// Root only, for ONE data file of the system (`/usr/lib/os-release`): as strict as the system, never a place a tool is trusted from.
    DataFile,
}

/// Why a floor cannot be made.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum FloorRefusal {
    /// No anchor was given: a system floor without an anchor trusts nothing.
    NoAnchor,
    /// An anchor is relative or has a `.` or `..` part.
    NotPlain,
    /// An anchor lies below a never-trusted place.
    NeverTrusted,
    /// An anchor lies outside (or above) the compiled set of system folders.
    OutsideSystemSet,
    /// An anchor is not a folder owned by root that nobody else can write, on every part of its way.
    AnchorNotTrusted,
}

/// What a caller hands over to narrow a trusted path. Make one with [`Floor::person`] or [`Floor::system`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor {
    pub(crate) owners: Owners,
    /// `None`: no anchor limit (the person's folders). `Some`: the path must lie below one of these.
    pub(crate) anchors: Option<Vec<PathBuf>>,
}

impl Floor {
    /// The floor of the person's own folders (the key folder, an unpackaged module folder): every part is owned by this user or
    /// root and not writable by others; an ancestor that others can write is accepted only with the sticky bit.
    #[must_use]
    pub fn person() -> Self {
        Self {
            owners: Owners::RootOrThisUser,
            anchors: None,
        }
    }

    /// The floor of the system: every part of the way is owned by root, nobody else can write any of them, there is no sticky
    /// exception, and the path lies below one of `anchors`. There is NO option for the person as owner.
    ///
    /// # Errors
    /// [`FloorRefusal`]: no anchor, or an anchor that is not plain, is below a never-trusted place, is not below one folder of the
    /// compiled system set, or is not a root-owned folder nobody else can write.
    pub fn system(anchors: &[PathBuf]) -> Result<Self, FloorRefusal> {
        if anchors.is_empty() {
            return Err(FloorRefusal::NoAnchor);
        }
        let raw = Self {
            owners: Owners::RootOnly,
            anchors: None,
        };
        for anchor in anchors {
            if !anchor.is_absolute()
                || anchor
                    .components()
                    .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
            {
                return Err(FloorRefusal::NotPlain);
            }
            if NEVER.iter().any(|never| anchor.starts_with(never)) {
                return Err(FloorRefusal::NeverTrusted);
            }
            if !SYSTEM_SET.iter().any(|set| anchor.starts_with(set)) {
                return Err(FloorRefusal::OutsideSystemSet);
            }
            check_trusted_path(anchor, &raw, Target::Folder).map_err(|refusal| match refusal {
                TrustedPathRefusal::NeverTrusted => FloorRefusal::NeverTrusted,
                _ => FloorRefusal::AnchorNotTrusted,
            })?;
        }
        Ok(Self {
            owners: Owners::RootOnly,
            anchors: Some(anchors.to_vec()),
        })
    }

    /// The floor of root's own state: every part of the way is owned by root, nobody else can write any of them, there is no sticky
    /// exception, no link, and the path lies below [`STATE_ANCHOR`]. It is no system floor: `is_system` is false, so no tool is trusted
    /// from it.
    ///
    /// # Errors
    /// [`FloorRefusal::AnchorNotTrusted`]: the anchor is not there or is not a root-owned folder nobody else can write.
    pub fn root_state() -> Result<Self, FloorRefusal> {
        Self::root_state_at(Path::new(STATE_ANCHOR))
    }

    pub(crate) fn root_state_at(anchor: &Path) -> Result<Self, FloorRefusal> {
        let raw = Self {
            owners: Owners::State,
            anchors: None,
        };
        check_trusted_path(anchor, &raw, Target::Folder).map_err(|refusal| match refusal {
            TrustedPathRefusal::NeverTrusted => FloorRefusal::NeverTrusted,
            _ => FloorRefusal::AnchorNotTrusted,
        })?;
        Ok(Self {
            owners: Owners::State,
            anchors: Some(vec![anchor.to_path_buf()]),
        })
    }

    /// The floor of ONE root-owned data file of the system (the anchor is the file itself): every part of the way is owned by root,
    /// nobody else can write any of them, no sticky exception, no link. It is no system floor: no tool is trusted from it.
    #[must_use]
    pub(crate) fn data_file(file: &Path) -> Self {
        Self {
            owners: Owners::DataFile,
            anchors: Some(vec![file.to_path_buf()]),
        }
    }

    /// Whether the sticky exception is closed (every floor but the person's): a folder others can write is refused, sticky or not.
    #[must_use]
    pub(crate) fn no_sticky(&self) -> bool {
        self.owners != Owners::RootOrThisUser
    }

    /// Whether this floor leads to programs that run as root (owner root only).
    #[must_use]
    pub fn is_system(&self) -> bool {
        self.owners == Owners::RootOnly
    }

    pub(crate) fn holds(&self, path: &Path) -> bool {
        self.anchors
            .as_ref()
            .is_none_or(|anchors| anchors.iter().any(|anchor| path.starts_with(anchor)))
    }
}
