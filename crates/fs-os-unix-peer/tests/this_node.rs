//! The node of this build answers its parts for real (Linux and Android): the parts, not the rich checks behind them, are what a
//! caller meets. Folders are made below the crate folder (never `/tmp`: the rules refuse it).
//!
//! Pattern: Table of rows - one row per part of the linux node, the code of the refusal where it refuses.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::ffi::OsStr;
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use fs_core_os::{Install, PathFloor, PathTarget};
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
fn this_build_picks_the_linux_node() {
    assert_eq!(this_node().name(), "linux");
}

#[test]
fn a_private_folder_opens_and_a_loose_one_is_refused() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    assert!(
        this_node()
            .private_folder()
            .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
            .is_ok()
    );
    chmod(bench.path(), 0o755);
    assert_eq!(
        code(
            this_node()
                .private_folder()
                .open_private(bench.path(), &fs_core_os::FolderOwner::ThisUser)
        ),
        "not-private"
    );
}

#[test]
fn the_peer_of_a_local_stream_is_this_user_and_the_part_says_so() {
    let (one, two) = std::os::unix::net::UnixStream::pair().expect("pair");
    let facts = this_node().peer().peer_of(one.as_fd()).expect("peer facts");
    assert_eq!(facts.pid, std::process::id());
    assert_eq!(this_node().peer().is_same_user(&facts), Ok(true));
    let other = fs_core_os::PeerFacts {
        user: fs_core_os::UserId::from_unix_uid(
            rustix::process::geteuid().as_raw().wrapping_add(1),
        ),
        ..facts
    };
    assert_eq!(this_node().peer().is_same_user(&other), Ok(false));
    drop(two);
}

#[test]
fn the_process_handle_of_the_peer_is_proved_and_names_the_program_it_runs() {
    let (one, _two) = std::os::unix::net::UnixStream::pair().expect("pair");
    let facts = this_node().peer().peer_of(one.as_fd()).expect("peer facts");
    let handle = this_node().peer().peer_process(&facts).expect("handle");
    let image = this_node()
        .process_image()
        .image_of(handle.as_fd())
        .expect("image");
    assert_eq!(
        image.path,
        std::env::current_exe()
            .expect("exe")
            .canonicalize()
            .expect("canonical")
    );
    // a reused process id (facts of another start) gets no handle
    let reused = fs_core_os::PeerFacts {
        started: fs_core_os::ProcessStart::from_raw(1),
        ..facts
    };
    assert_eq!(code(this_node().peer().peer_process(&reused)), "gone");
}

#[test]
fn the_boot_clock_counts() {
    let (id, ticks) = this_node().boot_clock().boot_ticks().expect("boot ticks");
    let (again, later) = this_node().boot_clock().boot_ticks().expect("boot ticks");
    assert_eq!(id, again);
    assert!(later >= ticks);
}

#[test]
fn a_trusted_path_is_judged_by_handle_and_a_file_below_it_by_the_kind_of_install() {
    let bench = bench();
    chmod(bench.path(), 0o700);
    std::fs::write(bench.path().join("module.toml"), b"x").expect("write");
    chmod(&bench.path().join("module.toml"), 0o600);
    let node = this_node();
    let folder = node
        .trusted_path()
        .judge(bench.path(), &PathFloor::Person, PathTarget::Folder)
        .expect("folder");
    let file = node
        .file_handle()
        .open_in(
            &folder,
            OsStr::new("module.toml"),
            Install::Unpackaged,
            PathTarget::File,
        )
        .expect("file");
    assert!(node.file_handle().reopen_for_read(&file).is_ok());
    assert_eq!(
        code(node.file_handle().open_in(
            &folder,
            OsStr::new("../x"),
            Install::Unpackaged,
            PathTarget::File
        )),
        "not-trusted"
    );
    assert_eq!(
        code(node.file_handle().open_in(
            &folder,
            OsStr::new("module.toml"),
            Install::Packaged,
            PathTarget::File
        )),
        "not-owner"
    );
}
