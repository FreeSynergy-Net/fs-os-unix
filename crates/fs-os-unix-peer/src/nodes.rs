//! The family nodes as one `OsNode` each, and the pick of the node of this build.
//!
//! Pattern: Composite (the family tree) + Null Object - a child node implements every part: what it inherits it delegates to its
//! parent (a macro writes the delegation once), what is its own it overrides (in its own file), what nobody gave is the root's
//! `Away`. `this_node` picks ONE node by the TARGET of the build, never by an environment variable, a setting or a flag: a Linux or
//! Android build (not harmony's `ohos`) gets the Linux node, a harmony build (`ohos`) its own node (every part away, never the Linux
//! answer), an apple build the apple node, another Unix build the shared Unix node, every other family the root (all away).

use fs_core_os::OsNode;
/// Implements the parts a node takes from the node it extends: the private folder, the key file and the kind of link.
#[cfg(unix)]
macro_rules! inherit_from {
    ($node:ty, $parent:expr) => {
        impl PrivateFolderPart for $node {
            fn open_private(&self, folder: &Path, owner: &FolderOwner) -> Answer<PrivateFolder> {
                $parent.open_private(folder, owner)
            }
        }
        impl KeyFilePart for $node {
            fn read_key(&self, folder: &PrivateFolder, name: &OsStr) -> Answer<Vec<u8>> {
                $parent.read_key(folder, name)
            }
            fn write_key(&self, folder: &PrivateFolder, name: &OsStr, bytes: &[u8]) -> Answer<()> {
                $parent.write_key(folder, name, bytes)
            }
        }
        impl LinkPart for $node {
            fn kind(&self) -> Answer<LinkKind> {
                $parent.kind()
            }
            fn listen(&self, place: &fs_core_os::ListenPlace<'_>) -> Answer<fs_core_os::Listener> {
                $parent.listen(place)
            }
            fn connect(&self, place: &fs_core_os::ListenPlace<'_>) -> Answer<fs_core_os::Link> {
                $parent.connect(place)
            }
        }
        impl OutputFolderPart for $node {
            fn open_output(&self, path: &Path) -> Answer<OutputFolder> {
                $parent.open_output(path)
            }
            fn read_passed_file(&self, path: &Path, limit: u64) -> Answer<PassedFile> {
                $parent.read_passed_file(path, limit)
            }
        }
    };
}

/// A node that extends the shared Unix node.
#[cfg(unix)]
macro_rules! inherit_unix {
    ($node:ty) => {
        inherit_from!($node, UnixNode);
    };
}

/// Implements the parts a node does not answer (the root's away).
#[cfg(unix)]
macro_rules! away_parts {
    ($node:ty: $($part:ident),*) => { $(impl $part for $node {})* };
}

/// A node without its own way to look at processes: `running` is `Unknown`, never `No` (a family without a way writes `Unknown`);
/// the Linux process query lives in `fs-os-linux` and is composed by the host.
#[cfg(unix)]
macro_rules! no_way_processes {
    ($node:ty) => {
        impl ProcessesPart for $node {
            fn running(&self, _files: &fs_core_os::PackageFiles) -> fs_core_os::Running {
                fs_core_os::Running::Unknown
            }
        }
    };
}

/// Makes a node an `OsNode`: every accessor is the node itself.
#[cfg(unix)]
macro_rules! os_node {
    ($node:ty, $name:literal) => {
        impl OsNode for $node {
            fn name(&self) -> &'static str {
                $name
            }
            fn peer(&self) -> &dyn PeerPart {
                self
            }
            fn trusted_path(&self) -> &dyn TrustedPathPart {
                self
            }
            fn trusted_program(&self) -> &dyn TrustedProgramPart {
                self
            }
            fn process_image(&self) -> &dyn ProcessImagePart {
                self
            }
            fn key_file(&self) -> &dyn KeyFilePart {
                self
            }
            fn private_folder(&self) -> &dyn PrivateFolderPart {
                self
            }
            fn file_handle(&self) -> &dyn FileHandlePart {
                self
            }
            fn module_folder(&self) -> &dyn ModuleFolderPart {
                self
            }
            fn privilege(&self) -> &dyn PrivilegePart {
                self
            }
            fn boot_clock(&self) -> &dyn BootClockPart {
                self
            }
            fn link(&self) -> &dyn LinkPart {
                self
            }
            fn places(&self) -> &dyn PlacesPart {
                self
            }
            fn processes(&self) -> &dyn ProcessesPart {
                self
            }
            fn package_system(&self) -> &dyn PackageSystemPart {
                self
            }
            fn output_folder(&self) -> &dyn OutputFolderPart {
                self
            }
        }
    };
}

#[cfg(unix)]
mod unix_family {
    use std::ffi::OsStr;
    use std::path::Path;

    use crate::unix_node::UnixNode;
    use fs_core_os::Answer;
    use fs_core_os::OsNode;
    use fs_core_os::sealed::Sealed;
    use fs_core_os::{
        BootClockPart, FileHandlePart, FolderOwner, KeyFilePart, LinkKind, LinkPart,
        ModuleFolderPart, OutputFolder, OutputFolderPart, PackageSystemPart, PassedFile, PeerPart,
        PlacesPart, PrivateFolder, PrivateFolderPart, PrivilegePart, ProcessImagePart,
        ProcessesPart, TrustedPathPart, TrustedProgramPart,
    };

    /// The apple node: the shared POSIX parts, and everything that is apple's own is away until its node brings it.
    #[derive(Clone, Copy, Debug, Default)]
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "ios")),
        expect(
            dead_code,
            reason = "the apple build picks it in this_node; other builds only compile it"
        )
    )]
    pub struct AppleNode;

    impl Sealed for AppleNode {}

    // the shared Unix node: private folder, key file, link; the rest is away
    away_parts!(UnixNode: PeerPart, TrustedPathPart, TrustedProgramPart, ProcessImagePart, FileHandlePart, ModuleFolderPart,
        PrivilegePart, BootClockPart, PlacesPart, PackageSystemPart);
    no_way_processes!(UnixNode);
    os_node!(UnixNode, "unix");

    // the apple node: the shared parts, the rest away until its own node
    inherit_unix!(AppleNode);
    away_parts!(AppleNode: PeerPart, TrustedPathPart, TrustedProgramPart, ProcessImagePart, FileHandlePart, ModuleFolderPart,
        PrivilegePart, BootClockPart, PlacesPart, PackageSystemPart);
    no_way_processes!(AppleNode);
    os_node!(AppleNode, "apple");

    /// A connected local stream of the Unix families as a link: its own descriptor is the end the peer part reads.
    #[must_use]
    pub fn local_link(stream: std::os::unix::net::UnixStream) -> fs_core_os::Link {
        fs_core_os::Link::new(Box::new(crate::link_unix::UnixLink(stream)))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_family {
    use std::ffi::OsStr;
    use std::path::Path;

    use crate::linux_node::LinuxNode;
    use crate::unix_node::UnixNode;
    use fs_core_os::Answer;
    use fs_core_os::OsNode;
    use fs_core_os::{
        BootClockPart, FileHandlePart, FolderOwner, KeyFilePart, LinkKind, LinkPart,
        ModuleFolderPart, OutputFolder, OutputFolderPart, PackageSystemPart, PassedFile, PeerPart,
        PlacesPart, PrivateFolder, PrivateFolderPart, PrivilegePart, ProcessImagePart,
        ProcessesPart, TrustedPathPart, TrustedProgramPart,
    };

    inherit_unix!(LinuxNode);
    away_parts!(LinuxNode: PlacesPart, PackageSystemPart);
    no_way_processes!(LinuxNode);
    os_node!(LinuxNode, "linux");
}

#[cfg(unix)]
pub use unix_family::local_link;

/// The node of this build, picked by the target.
#[must_use]
pub fn this_node() -> &'static dyn OsNode {
    #[cfg(all(target_os = "android", not(target_env = "ohos")))]
    {
        &fs_core_os::AndroidNode
    }
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    {
        &crate::linux_node::LinuxNode
    }
    #[cfg(all(any(target_os = "macos", target_os = "ios"), not(target_env = "ohos")))]
    {
        &unix_family::AppleNode
    }
    #[cfg(all(
        unix,
        not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )),
        not(target_env = "ohos")
    ))]
    {
        &crate::unix_node::UnixNode
    }
    #[cfg(target_env = "ohos")]
    {
        &fs_core_os::HarmonyNode
    }
    #[cfg(all(not(unix), not(target_env = "ohos")))]
    {
        &fs_core_os::RootNode
    }
}
