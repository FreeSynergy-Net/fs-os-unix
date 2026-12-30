//! The key file part of the node of this build: read, create-new, the refusals and the sweep of a crashed write (Linux and Android).
//! Folders are made below the crate folder (never `/tmp`: the rules refuse it).
//!
//! Pattern: Table of rows - one row per case of the key file part, the code of the refusal where it refuses.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::ffi::OsStr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use fs_os_unix_peer::this_node;

fn bench() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("bench folder")
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn code<T>(answer: Result<T, fs_core_os::Refusal>) -> &'static str {
    answer.err().map_or("answered", fs_core_os::Refusal::code)
}

#[test]
fn a_key_file_is_read_through_a_private_folder_and_a_loose_or_linked_one_is_refused() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    let key = bench.path().join("door.key");
    std::fs::write(&key, b"secret").expect("write");
    chmod(&key, 0o600);
    let folder = this_node()
        .private_folder()
        .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        .expect("folder");
    assert_eq!(
        this_node()
            .key_file()
            .read_key(&folder, OsStr::new("door.key"))
            .expect("key"),
        b"secret"
    );
    chmod(&key, 0o640);
    assert_eq!(
        code(
            this_node()
                .key_file()
                .read_key(&folder, OsStr::new("door.key"))
        ),
        "not-private"
    );
    chmod(&key, 0o600);
    std::fs::hard_link(&key, bench.path().join("second")).expect("link");
    assert_eq!(
        code(
            this_node()
                .key_file()
                .read_key(&folder, OsStr::new("door.key"))
        ),
        "too-many-links"
    );
    // a key that is not there is `gone`, so a store can tell "no such key" from "cannot look"
    assert_eq!(
        code(
            this_node()
                .key_file()
                .read_key(&folder, OsStr::new("not-there"))
        ),
        "gone"
    );
    std::os::unix::fs::symlink(&key, bench.path().join("via")).expect("symlink");
    assert_eq!(
        code(this_node().key_file().read_key(&folder, OsStr::new("via"))),
        "unlookable"
    );
}

#[test]
fn a_name_that_is_not_one_plain_name_is_refused_by_the_key_file_part() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    let folder = this_node()
        .private_folder()
        .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        .expect("folder");
    for bad in ["a/b", "..", ".", "", "a\0b"] {
        assert_eq!(
            code(this_node().key_file().read_key(&folder, OsStr::new(bad))),
            "not-trusted",
            "{bad:?}"
        );
    }
}

#[test]
fn a_key_is_created_with_mode_0600_never_overwritten_and_read_back() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    let folder = this_node()
        .private_folder()
        .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        .expect("folder");
    let keys = this_node().key_file();
    keys.write_key(&folder, OsStr::new("door.key"), b"seed-bytes")
        .expect("created");
    let made = std::fs::metadata(bench.path().join("door.key")).expect("meta");
    assert_eq!(made.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        keys.read_key(&folder, OsStr::new("door.key")).expect("key"),
        b"seed-bytes"
    );
    // taken names are refused whatever they are: the same file, and a link to another file (the link is not followed)
    assert_eq!(
        code(keys.write_key(&folder, OsStr::new("door.key"), b"other")),
        "already-there"
    );
    std::os::unix::fs::symlink(bench.path().join("elsewhere"), bench.path().join("via"))
        .expect("symlink");
    assert_eq!(
        code(keys.write_key(&folder, OsStr::new("via"), b"other")),
        "already-there"
    );
    assert!(!bench.path().join("elsewhere").exists());
    // no temporary name is left behind on the good path or on the refused ones: only the key and the link of this row
    let mut names: Vec<String> = std::fs::read_dir(bench.path())
        .expect("dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert_eq!(names, ["door.key", "via"]);
    assert_eq!(
        std::fs::metadata(bench.path().join("door.key"))
            .expect("meta")
            .nlink(),
        1
    );
    assert_eq!(
        keys.read_key(&folder, OsStr::new("door.key")).expect("key"),
        b"seed-bytes"
    );
}

#[test]
fn a_key_of_no_bytes_or_too_many_or_with_a_path_for_a_name_is_refused_and_leaves_no_file() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    let folder = this_node()
        .private_folder()
        .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        .expect("folder");
    let keys = this_node().key_file();
    assert_eq!(
        code(keys.write_key(&folder, OsStr::new("a"), b"")),
        "too-large"
    );
    assert_eq!(
        code(keys.write_key(&folder, OsStr::new("a"), &vec![1_u8; 64 * 1024 + 1])),
        "too-large"
    );
    for name in ["", ".", "..", "x/y", "../x", "a\0b"] {
        assert_eq!(
            code(keys.write_key(&folder, OsStr::new(name), b"k")),
            "not-trusted",
            "{name:?}"
        );
    }
    assert_eq!(std::fs::read_dir(bench.path()).expect("dir").count(), 0);
}

#[test]
fn a_leftover_temporary_name_of_a_crashed_write_is_swept_and_the_key_reads_again() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    let folder = this_node()
        .private_folder()
        .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        .expect("folder");
    let keys = this_node().key_file();
    keys.write_key(&folder, OsStr::new("door.key"), b"seed-bytes")
        .expect("created");
    // the state of a crash between the link and the removal of the temporary name: a second name of the same file
    let leftover = bench.path().join("door.key.partial-0123456789abcdef");
    std::fs::hard_link(bench.path().join("door.key"), &leftover).expect("link");
    // other names that must stay: another shape, upper case hex, another file of the right shape
    std::fs::write(bench.path().join("door.key.partial-zz"), b"x").expect("other shape");
    std::fs::write(bench.path().join("door.key.partial-0123456789ABCDEF"), b"x").expect("upper");
    std::fs::write(bench.path().join("door.key.partial-fedcba9876543210"), b"x")
        .expect("other file");
    assert_eq!(
        keys.read_key(&folder, OsStr::new("door.key")).expect("key"),
        b"seed-bytes"
    );
    assert!(!leftover.exists(), "the second name of the key is gone");
    let mut names: Vec<String> = std::fs::read_dir(bench.path())
        .expect("dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "door.key",
            "door.key.partial-0123456789ABCDEF",
            "door.key.partial-fedcba9876543210",
            "door.key.partial-zz"
        ]
    );
}

#[test]
fn a_key_name_over_the_bound_is_too_large_and_the_longest_name_works() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    let folder = this_node()
        .private_folder()
        .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        .expect("folder");
    let keys = this_node().key_file();
    let longest = "k".repeat(230);
    keys.write_key(&folder, OsStr::new(&longest), b"seed")
        .expect("longest");
    assert_eq!(
        keys.read_key(&folder, OsStr::new(&longest)).expect("key"),
        b"seed"
    );
    let too_long = "k".repeat(231);
    assert_eq!(
        code(keys.write_key(&folder, OsStr::new(&too_long), b"seed")),
        "too-large"
    );
    assert_eq!(std::fs::read_dir(bench.path()).expect("dir").count(), 1);
}

#[test]
fn a_private_folder_that_is_not_there_is_gone_and_a_file_is_the_wrong_kind() {
    let bench = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("bench");
    let code = |answer: Result<_, fs_core_os::Refusal>| {
        answer.err().map_or("answered", |refusal| refusal.code())
    };
    assert_eq!(
        code(this_node().private_folder().open_private(
            &bench.path().join("nothing-here"),
            &fs_core_os::FolderOwner::ThisUser
        )),
        "gone"
    );
    std::fs::write(bench.path().join("a-file"), b"x").expect("file");
    assert_eq!(
        code(this_node().private_folder().open_private(
            &bench.path().join("a-file"),
            &fs_core_os::FolderOwner::ThisUser
        )),
        "wrong-kind"
    );
}
