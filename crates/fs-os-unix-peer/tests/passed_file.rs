//! A file of the person passed into an output: regular, one name, within the limit, byte for byte; never a link, a device node or a hard link.
//!
//! Pattern: Contract test - the part as a build uses it, through the node of this build, on real files of a temporary place.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use fs_os_contract::{Answer, OutputFolder, PassedFile, Refusal, RefusedReason};

fn open(path: &Path) -> Answer<OutputFolder> {
    fs_os_unix_peer::this_node()
        .output_folder()
        .open_output(path)
}

fn passed(path: &Path, limit: u64) -> Answer<PassedFile> {
    fs_os_unix_peer::this_node()
        .output_folder()
        .read_passed_file(path, limit)
}

fn why<T>(answer: Answer<T>) -> Option<RefusedReason> {
    match answer.err() {
        Some(Refusal::Refused(reason)) => Some(reason),
        _ => None,
    }
}

#[test]
fn a_regular_file_is_passed_byte_for_byte() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let source = tmp.path().join("pic.bin");
    let bytes: Vec<u8> = (0..=255).collect();
    fs::write(&source, &bytes).expect("a file");
    let file = passed(&source, 1024).expect("read");
    let mut folder = open(&tmp.path().join("o")).expect("opens");
    folder
        .write_file(Path::new("media/pic.bin"), file.bytes())
        .expect("written");
    folder.finish();
    assert_eq!(
        fs::read(tmp.path().join("o/media/pic.bin")).expect("read"),
        bytes
    );
}

#[test]
fn a_file_over_the_limit_is_refused_at_the_limit_and_one_over() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let source = tmp.path().join("f");
    fs::write(&source, [0_u8; 10]).expect("a file");
    assert!(passed(&source, 10).is_ok());
    assert_eq!(why(passed(&source, 9)), Some(RefusedReason::TooLarge));
}

#[test]
fn a_passed_link_is_not_followed() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let real = tmp.path().join("real");
    fs::write(&real, b"x").expect("a file");
    let link = tmp.path().join("link");
    symlink(&real, &link).expect("a link");
    assert_eq!(why(passed(&link, 10)), Some(RefusedReason::SymbolicLink));
}

#[test]
fn a_hard_link_is_refused() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let real = tmp.path().join("real");
    fs::write(&real, b"x").expect("a file");
    fs::hard_link(&real, tmp.path().join("second")).expect("a hard link");
    assert_eq!(why(passed(&real, 10)), Some(RefusedReason::TooManyLinks));
}

#[test]
fn a_folder_is_refused_and_a_missing_file_is_unlookable() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    assert_eq!(why(passed(tmp.path(), 10)), Some(RefusedReason::WrongKind));
    assert_eq!(
        why(passed(&tmp.path().join("none"), 10)),
        Some(RefusedReason::Unlookable)
    );
}

#[test]
fn a_device_node_is_refused_before_it_is_opened() {
    assert_eq!(
        why(passed(Path::new("/dev/null"), 10)),
        Some(RefusedReason::WrongKind)
    );
}
