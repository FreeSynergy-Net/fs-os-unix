//! Rows of the module folder, the files below a judged folder and the read through a judged handle.
//!
//! Pattern: Specification rows through the public API - folders are made below the crate folder (never /tmp: the rules refuse it),
//! the system rows use real tools of the host (`/usr/bin/true`) and the real root-owned folders.

#![cfg(unix)]

use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::{
    Floor, Install, ModuleFolderRefusal, Target, TrustedPathRefusal, check_module_folder,
    check_trusted_path, open_in_folder, reopen_for_read,
};

fn bench() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("a folder below the crate")
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn private_tree() -> (tempfile::TempDir, PathBuf) {
    let dir = bench();
    let deep = dir.path().join("a").join("b");
    std::fs::create_dir_all(&deep).expect("dirs");
    for d in [dir.path().to_path_buf(), dir.path().join("a"), deep.clone()] {
        chmod(&d, 0o700);
    }
    (dir, deep)
}

#[test]
fn an_unpackaged_module_folder_of_mine_is_trusted_and_a_bad_one_is_refused() {
    let (_dir, deep) = private_tree();
    let service = deep.join("service");
    std::fs::write(&service, b"x").expect("file");
    chmod(&service, 0o700);
    let name = std::ffi::OsStr::new("service");
    let facts = check_module_folder(&deep, name, false, &Floor::person()).expect("trusted");
    assert!(facts.file().as_raw_fd_is_valid());
    // a link as the file
    std::fs::remove_file(&service).expect("rm");
    std::os::unix::fs::symlink("/usr/bin/true", &service).expect("link");
    assert_eq!(
        check_module_folder(&deep, name, false, &Floor::person()).unwrap_err(),
        ModuleFolderRefusal::File
    );
    // a missing file
    std::fs::remove_file(&service).expect("rm");
    assert_eq!(
        check_module_folder(&deep, name, false, &Floor::person()).unwrap_err(),
        ModuleFolderRefusal::File
    );
    // a name with a separator
    for bad in ["a/b", "..", "", "."] {
        assert_eq!(
            check_module_folder(&deep, std::ffi::OsStr::new(bad), false, &Floor::person())
                .unwrap_err(),
            ModuleFolderRefusal::NotAName,
            "{bad:?}"
        );
    }
    // the person's folder is not a packaged one
    assert!(check_module_folder(&deep, name, true, &Floor::person()).is_err());
}

trait Valid {
    fn as_raw_fd_is_valid(&self) -> bool;
}

impl Valid for std::os::fd::OwnedFd {
    fn as_raw_fd_is_valid(&self) -> bool {
        use std::os::fd::AsRawFd as _;
        self.as_raw_fd() >= 0
    }
}

#[test]
fn a_file_in_a_judged_folder_is_judged_by_the_kind_of_install() {
    let (_dir, deep) = private_tree();
    let folder = check_trusted_path(&deep, &Floor::person(), Target::Folder).expect("trusted");
    let file = deep.join("f");
    std::fs::write(&file, b"x").expect("file");
    chmod(&file, 0o600);
    let name = std::ffi::OsStr::new("f");
    // a file of the person: unpackaged accepted, packaged (root only) refused as a wrong owner
    assert!(open_in_folder(&folder, name, Install::Unpackaged, Target::RegularFile).is_ok());
    assert_eq!(
        open_in_folder(&folder, name, Install::Packaged, Target::RegularFile).unwrap_err(),
        TrustedPathRefusal::WrongOwner
    );
    // group or other write is refused
    chmod(&file, 0o660);
    assert_eq!(
        open_in_folder(&folder, name, Install::Unpackaged, Target::RegularFile).unwrap_err(),
        TrustedPathRefusal::Writable
    );
    // the setuid and the setgid bit are refused, each
    for bits in [0o4700, 0o2700] {
        chmod(&file, bits);
        assert_eq!(
            open_in_folder(&folder, name, Install::Unpackaged, Target::RegularFile).unwrap_err(),
            TrustedPathRefusal::SpecialBits,
            "{bits:o}"
        );
    }
    // a file is no folder; a name with a separator is no name
    chmod(&file, 0o600);
    assert_eq!(
        open_in_folder(&folder, name, Install::Unpackaged, Target::Folder).unwrap_err(),
        TrustedPathRefusal::Unreadable
    );
    assert!(
        open_in_folder(
            &folder,
            std::ffi::OsStr::new("a/b"),
            Install::Unpackaged,
            Target::RegularFile
        )
        .is_err()
    );
    // a link is refused
    std::os::unix::fs::symlink("/usr/bin/true", deep.join("l")).expect("link");
    assert_eq!(
        open_in_folder(
            &folder,
            std::ffi::OsStr::new("l"),
            Install::Unpackaged,
            Target::RegularFile
        )
        .unwrap_err(),
        TrustedPathRefusal::Symlink
    );
    // a file of root (`/usr/bin/true`), judged in its own folder: packaged accepted, unpackaged refused as a third owner
    let tools = check_trusted_path(
        Path::new("/usr/bin"),
        &Floor::system(&[PathBuf::from("/usr/bin")]).expect("floor"),
        Target::Folder,
    )
    .expect("tools");
    let true_name = std::ffi::OsStr::new("true");
    assert!(open_in_folder(&tools, true_name, Install::Packaged, Target::RegularFile).is_ok());
    assert_eq!(
        open_in_folder(&tools, true_name, Install::Unpackaged, Target::RegularFile).unwrap_err(),
        TrustedPathRefusal::WrongOwner
    );
}

#[test]
fn a_module_file_with_a_setuid_or_setgid_bit_is_refused() {
    let (_dir, deep) = private_tree();
    let service = deep.join("service");
    std::fs::write(&service, b"x").expect("file");
    for bits in [0o4700, 0o2700] {
        chmod(&service, bits);
        assert_eq!(
            check_module_folder(
                &deep,
                std::ffi::OsStr::new("service"),
                false,
                &Floor::person()
            )
            .unwrap_err(),
            ModuleFolderRefusal::SpecialBits,
            "{bits:o}"
        );
    }
}

/// The handles are path handles and cannot be read: the content is read by re-opening the judged handle, and a path swapped after
/// the check does not change what is read.
#[test]
fn the_module_file_is_read_through_its_judged_handle() {
    use std::io::Read as _;
    let (_dir, deep) = private_tree();
    let service = deep.join("service");
    std::fs::write(&service, b"judged content").expect("file");
    chmod(&service, 0o600);
    let facts = check_module_folder(
        &deep,
        std::ffi::OsStr::new("service"),
        false,
        &Floor::person(),
    )
    .expect("trusted");
    let other = deep.join("other");
    std::fs::write(&other, b"swapped content").expect("file");
    chmod(&other, 0o600);
    std::fs::rename(&other, &service).expect("swap");
    let mut text = String::new();
    reopen_for_read(facts.file().as_fd())
        .expect("reopen")
        .read_to_string(&mut text)
        .expect("read");
    assert_eq!(text, "judged content");
}
