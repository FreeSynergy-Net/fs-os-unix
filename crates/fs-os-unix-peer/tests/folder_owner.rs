//! The Unix judge of `FolderOwner`: the owner and the mode are asked of the open handle of the folder.
//!
//! Pattern: Guard - one row per way a folder is not the private folder of the asked account.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use fs_core_os::{FolderOwner, OsAccount, Refusal, RefusedReason};

fn my_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn open(path: &Path, owner: &FolderOwner) -> Result<(), RefusedReason> {
    match fs_os_unix_peer::this_node()
        .private_folder()
        .open_private(path, owner)
    {
        Ok(_) => Ok(()),
        Err(Refusal::Refused(reason)) => Err(reason),
        Err(other) => panic!("unexpected answer: {other:?}"),
    }
}

fn folder(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).expect("chmod");
    dir
}

fn account(uid: u32) -> FolderOwner {
    FolderOwner::Account(OsAccount::unix(uid).expect("an ordinary account"))
}

#[test]
fn this_user_and_the_account_of_the_same_uid_open_a_private_folder() {
    // the test user may be root in a container: an account is never root, so that row only runs for an ordinary user
    let dir = folder(0o700);
    assert_eq!(open(dir.path(), &FolderOwner::ThisUser), Ok(()));
    if my_uid() != 0 && my_uid() != 65534 {
        assert_eq!(open(dir.path(), &account(my_uid())), Ok(()));
    }
}

#[test]
fn a_folder_of_another_account_is_refused_as_not_owner() {
    let dir = folder(0o700);
    let other = if my_uid() == 1000 { 1001 } else { 1000 };
    assert_eq!(
        open(dir.path(), &account(other)),
        Err(RefusedReason::NotOwner)
    );
}

#[test]
fn a_folder_owned_by_root_is_not_the_folder_of_this_user() {
    if my_uid() == 0 {
        return;
    }
    assert_eq!(
        open(Path::new("/"), &FolderOwner::ThisUser),
        Err(RefusedReason::NotOwner)
    );
}

#[test]
fn a_bit_for_group_or_others_is_refused() {
    for mode in [0o750, 0o705, 0o770, 0o707] {
        let dir = folder(mode);
        assert_eq!(
            open(dir.path(), &FolderOwner::ThisUser),
            Err(RefusedReason::NotPrivate),
            "mode {mode:04o}"
        );
    }
}

#[test]
fn a_link_and_a_file_are_refused_as_no_folder() {
    let dir = folder(0o700);
    let real = dir.path().join("real");
    std::fs::create_dir(&real).expect("dir");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::os::unix::fs::symlink(&real, dir.path().join("link")).expect("symlink");
    std::fs::write(dir.path().join("file"), b"x").expect("file");
    for name in ["link", "file"] {
        assert_eq!(
            open(&dir.path().join(name), &FolderOwner::ThisUser),
            Err(RefusedReason::WrongKind),
            "{name}"
        );
    }
}
