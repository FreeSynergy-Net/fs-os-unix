//! Rows of the trusted path: the walk, the floor, the program mint and the module folder.
//!
//! Pattern: Specification rows through the public API - folders are made below the crate folder (never /tmp: the rules refuse it),
//! the system rows use real tools of the host (`/usr/bin/true`) and the real root-owned folders.

#![cfg(unix)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::{Floor, Target, TrustedPathRefusal, check_trusted_path};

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
fn a_folder_of_mine_below_folders_of_mine_is_trusted_and_the_handle_comes_back() {
    let (_dir, deep) = private_tree();
    let facts = check_trusted_path(&deep, &Floor::person(), Target::Folder).expect("trusted");
    let meta = std::fs::metadata(&deep).expect("meta");
    assert_eq!((facts.device(), facts.inode()), (meta.dev(), meta.ino()));
}

#[test]
fn an_ancestor_that_others_can_write_is_refused() {
    let (dir, deep) = private_tree();
    chmod(&dir.path().join("a"), 0o777);
    assert_eq!(
        check_trusted_path(&deep, &Floor::person(), Target::Folder).unwrap_err(),
        TrustedPathRefusal::Writable
    );
}

#[test]
fn the_target_itself_is_never_writable_by_others() {
    let (_dir, deep) = private_tree();
    chmod(&deep, 0o775);
    assert_eq!(
        check_trusted_path(&deep, &Floor::person(), Target::Folder).unwrap_err(),
        TrustedPathRefusal::Writable
    );
}

#[test]
fn a_link_on_the_way_or_at_the_end_is_refused_and_never_followed() {
    let (dir, deep) = private_tree();
    std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("link")).expect("link");
    assert_eq!(
        check_trusted_path(
            &dir.path().join("link").join("b"),
            &Floor::person(),
            Target::Folder
        )
        .unwrap_err(),
        TrustedPathRefusal::Symlink
    );
    std::os::unix::fs::symlink(&deep, dir.path().join("end")).expect("link");
    assert_eq!(
        check_trusted_path(&dir.path().join("end"), &Floor::person(), Target::Folder).unwrap_err(),
        TrustedPathRefusal::Symlink
    );
}

#[test]
fn never_trusted_places_relative_and_dotted_paths_are_refused() {
    for never in [
        "/tmp",
        "/tmp/x",
        "/var/tmp/x",
        "/dev/shm",
        "/proc/self",
        "/sys/kernel",
        "/run/user",
    ] {
        assert_eq!(
            check_trusted_path(Path::new(never), &Floor::person(), Target::Folder).unwrap_err(),
            TrustedPathRefusal::NeverTrusted,
            "{never}"
        );
    }
    for plain in ["relative/dir", "/usr/../etc"] {
        assert_eq!(
            check_trusted_path(Path::new(plain), &Floor::person(), Target::Folder).unwrap_err(),
            TrustedPathRefusal::NotAbsolute
        );
    }
}

#[test]
fn a_file_is_no_folder_and_a_folder_is_no_file() {
    let (_dir, deep) = private_tree();
    let file = deep.join("f");
    std::fs::write(&file, b"x").expect("file");
    chmod(&file, 0o600);
    assert!(check_trusted_path(&file, &Floor::person(), Target::Folder).is_err());
    assert!(check_trusted_path(&file, &Floor::person(), Target::RegularFile).is_ok());
    assert_eq!(
        check_trusted_path(&deep, &Floor::person(), Target::RegularFile).unwrap_err(),
        TrustedPathRefusal::NotTheTarget
    );
}

/// The swap: the file is replaced after the check. The handle that comes back is still the judged file; a second lookup by the path
/// finds the new one (this is why a caller reads through the handle).
#[test]
fn the_handle_stays_the_judged_file_when_the_path_is_swapped_after_the_check() {
    use std::os::fd::AsFd as _;
    let (_dir, deep) = private_tree();
    let file = deep.join("tool");
    std::fs::write(&file, b"judged").expect("file");
    chmod(&file, 0o600);
    let facts = check_trusted_path(&file, &Floor::person(), Target::RegularFile).expect("trusted");
    let other = deep.join("other");
    std::fs::write(&other, b"swapped").expect("file");
    std::fs::rename(&other, &file).expect("swap");
    let by_path = std::fs::metadata(&file).expect("meta");
    assert_ne!(by_path.ino(), facts.inode(), "the path now leads elsewhere");
    let stat = rustix::fs::fstat(facts.handle().as_fd()).expect("fstat");
    assert_eq!(stat.st_ino, facts.inode(), "the handle is the judged file");
}
