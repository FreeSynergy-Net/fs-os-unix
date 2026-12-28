//! Rows of the file below a folder handle: a file is made whole, an old one is replaced, a link in its place is replaced and not followed.
//!
//! Pattern: Table of rows - a folder of the test run stands in for the judged `/etc` folder (the judgement is a row of its own in
//! `tests/service_files.rs`); the temporary name is gone after a write.

use std::os::unix::fs::symlink;

use rustix::fs::{Mode, OFlags};

use crate::service_write::{FileMode, write_below};

fn handle(dir: &std::path::Path) -> rustix::fd::OwnedFd {
    rustix::fs::open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("the folder")
}

#[test]
fn a_file_is_made_whole_and_an_old_one_is_replaced() {
    let dir = tempfile::tempdir().expect("a folder");
    let folder = handle(dir.path());
    write_below(
        rustix::fd::AsFd::as_fd(&folder),
        "a.conf",
        "one\n",
        FileMode::Public,
    )
    .expect("written");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("a.conf")).expect("a file"),
        "one\n"
    );
    write_below(
        rustix::fd::AsFd::as_fd(&folder),
        "a.conf",
        "two\n",
        FileMode::Public,
    )
    .expect("replaced");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("a.conf")).expect("a file"),
        "two\n"
    );
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .expect("a list")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert_eq!(names, ["a.conf"], "no temporary file is left");
}

#[test]
fn a_link_in_place_of_the_file_is_replaced_not_followed() {
    let dir = tempfile::tempdir().expect("a folder");
    let elsewhere = tempfile::tempdir().expect("another folder");
    let target = elsewhere.path().join("victim");
    std::fs::write(&target, "keep").expect("a file");
    symlink(&target, dir.path().join("a.conf")).expect("a link");
    let folder = handle(dir.path());
    write_below(
        rustix::fd::AsFd::as_fd(&folder),
        "a.conf",
        "new\n",
        FileMode::Public,
    )
    .expect("written");
    assert_eq!(
        std::fs::read_to_string(&target).expect("the victim"),
        "keep"
    );
    assert!(
        !std::fs::symlink_metadata(dir.path().join("a.conf"))
            .expect("a file")
            .is_symlink()
    );
}

#[test]
fn a_taken_temporary_name_stops_the_write_and_leaves_it_alone() {
    let dir = tempfile::tempdir().expect("a folder");
    std::fs::write(dir.path().join(".a.conf.fsnew"), "other").expect("a file");
    let folder = handle(dir.path());
    let refused = write_below(
        rustix::fd::AsFd::as_fd(&folder),
        "a.conf",
        "x\n",
        FileMode::Public,
    );
    assert!(refused.is_err());
    assert!(!dir.path().join("a.conf").exists());
}

#[test]
fn a_public_file_is_0644_whatever_the_umask() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a folder");
    let folder = handle(dir.path());
    write_below(
        rustix::fd::AsFd::as_fd(&folder),
        "a.conf",
        "x\n",
        FileMode::Public,
    )
    .expect("written");
    let mode = std::fs::metadata(dir.path().join("a.conf"))
        .expect("a file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
}

/// A secret file is 0640 root:group. Only root may give a file to another group: a person who is not root gets the refusal and NO
/// file (not even a temporary one); the root run of this row is the CI job that runs as root (card: a root-owned test root).
#[test]
fn a_secret_file_is_0640_with_the_group_or_it_is_not_made_at_all() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().expect("a folder");
    let folder = handle(dir.path());
    let gid = rustix::process::getgid().as_raw();
    let made = write_below(
        rustix::fd::AsFd::as_fd(&folder),
        "s.conf",
        "secret\n",
        FileMode::Secret { gid },
    );
    if rustix::process::getuid().is_root() {
        made.expect("written");
        let meta = std::fs::metadata(dir.path().join("s.conf")).expect("a file");
        assert_eq!(
            (meta.permissions().mode() & 0o777, meta.uid(), meta.gid()),
            (0o640, 0, gid)
        );
    } else {
        assert!(
            made.is_err(),
            "a person who is not root cannot give a file to root"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).expect("a list").count(),
            0,
            "nothing is left behind"
        );
    }
}
