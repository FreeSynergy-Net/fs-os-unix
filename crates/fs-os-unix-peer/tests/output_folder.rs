//! The output folder part on real folders of a temporary place: new or empty, no link followed, nothing overwritten, nothing left behind
//! after a refusal, and a folder swapped in under the name is never removed.
//!
//! Pattern: Contract test - the part as a build uses it, through the node of this build.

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

fn text(path: &Path) -> String {
    fs::read_to_string(path).expect("a readable file")
}

#[test]
fn a_new_folder_is_made_and_a_file_in_a_subfolder_is_written() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let out = tmp.path().join("site");
    let mut folder = open(&out).expect("a new folder opens");
    folder
        .write_file(Path::new("a/b/index.html"), b"<p>hi</p>")
        .expect("written");
    folder.finish();
    assert_eq!(text(&out.join("a/b/index.html")), "<p>hi</p>");
}

#[test]
fn an_empty_existing_folder_is_used() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let mut folder = open(tmp.path()).expect("an empty folder opens");
    folder
        .write_file(Path::new("x.txt"), b"x")
        .expect("written");
    folder.finish();
    assert!(tmp.path().join("x.txt").is_file());
}

#[test]
fn a_folder_with_anything_in_it_is_refused_and_left_alone() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    fs::write(tmp.path().join("keep.txt"), b"mine").expect("a file");
    assert_eq!(why(open(tmp.path())), Some(RefusedReason::NotEmpty));
    assert_eq!(text(&tmp.path().join("keep.txt")), "mine");
}

#[test]
fn a_link_as_the_folder_is_refused() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let real = tmp.path().join("real");
    fs::create_dir(&real).expect("a folder");
    let link = tmp.path().join("link");
    symlink(&real, &link).expect("a link");
    assert_eq!(why(open(&link)), Some(RefusedReason::SymbolicLink));
}

#[test]
fn a_file_as_the_folder_is_refused() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let file = tmp.path().join("file");
    fs::write(&file, b"x").expect("a file");
    assert_eq!(why(open(&file)), Some(RefusedReason::WrongKind));
    assert_eq!(text(&file), "x");
}

#[test]
fn a_place_without_a_name_is_refused() {
    for bad in ["/", "", "..", "."] {
        assert_eq!(
            why(open(Path::new(bad))),
            Some(RefusedReason::NotAName),
            "{bad:?}"
        );
    }
}

#[test]
fn a_file_is_never_overwritten() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let mut folder = open(&tmp.path().join("o")).expect("opens");
    folder
        .write_file(Path::new("a.txt"), b"first")
        .expect("written");
    assert_eq!(
        why(folder.write_file(Path::new("a.txt"), b"second")),
        Some(RefusedReason::AlreadyThere)
    );
    folder.finish();
    assert_eq!(text(&tmp.path().join("o/a.txt")), "first");
}

#[test]
fn a_name_that_is_not_plain_is_refused() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let mut folder = open(&tmp.path().join("o")).expect("opens");
    for bad in ["../escape", "/abs/path", "a/../b", "./x", ""] {
        assert_eq!(
            why(folder.write_file(Path::new(bad), b"x")),
            Some(RefusedReason::NotAName),
            "{bad:?}"
        );
    }
    let long = "n".repeat(256);
    assert_eq!(
        why(folder.write_file(Path::new(&long), b"x")),
        Some(RefusedReason::NotAName)
    );
    let deep = vec!["d"; 33].join("/");
    assert_eq!(
        why(folder.write_file(Path::new(&deep), b"x")),
        Some(RefusedReason::TooDeep)
    );
}

#[test]
fn a_link_swapped_in_below_the_folder_is_not_followed() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).expect("a folder");
    let out = tmp.path().join("o");
    let mut folder = open(&out).expect("opens");
    symlink(&outside, out.join("sub")).expect("a link swapped in");
    assert_eq!(
        why(folder.write_file(Path::new("sub/x.txt"), b"x")),
        Some(RefusedReason::SymbolicLink)
    );
    assert!(!outside.join("x.txt").exists());
}

#[test]
fn a_link_in_place_of_a_file_is_not_followed() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let target = tmp.path().join("target.txt");
    fs::write(&target, b"original").expect("a file");
    let out = tmp.path().join("o");
    let mut folder = open(&out).expect("opens");
    symlink(&target, out.join("f.txt")).expect("a link swapped in");
    assert_eq!(
        why(folder.write_file(Path::new("f.txt"), b"x")),
        Some(RefusedReason::AlreadyThere)
    );
    assert_eq!(text(&target), "original");
}

#[test]
fn a_refused_build_leaves_nothing_behind() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let out = tmp.path().join("made");
    {
        let mut folder = open(&out).expect("opens");
        folder
            .write_file(Path::new("one/two/a.txt"), b"a")
            .expect("written");
        folder
            .write_file(Path::new("b.txt"), b"b")
            .expect("written");
        // dropped without finish: the build was refused
    }
    assert!(
        !out.exists(),
        "the folder it made is gone with everything in it"
    );
}

#[test]
fn an_existing_empty_folder_stays_but_is_emptied_after_a_refusal() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    {
        let mut folder = open(tmp.path()).expect("opens");
        folder
            .write_file(Path::new("a/b.txt"), b"b")
            .expect("written");
    }
    assert!(tmp.path().is_dir());
    assert_eq!(fs::read_dir(tmp.path()).expect("a folder").count(), 0);
}

#[test]
fn a_folder_swapped_in_under_the_name_is_never_removed() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let out = tmp.path().join("made");
    {
        let mut folder = open(&out).expect("opens");
        folder
            .write_file(Path::new("mine.txt"), b"m")
            .expect("written");
        // the folder we opened is moved away and another folder (with a file of somebody else) takes its name
        fs::rename(&out, tmp.path().join("moved")).expect("moved");
        fs::create_dir(&out).expect("another folder");
        fs::write(out.join("theirs.txt"), b"t").expect("a file of somebody else");
        // dropped without finish
    }
    assert_eq!(
        text(&out.join("theirs.txt")),
        "t",
        "the swapped-in folder is left alone"
    );
    assert!(
        !tmp.path().join("moved/mine.txt").exists(),
        "what we wrote is removed through the handle"
    );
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
fn a_rollback_removes_only_what_the_sink_made() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let out = tmp.path().join("o");
    {
        let mut folder = open(&out).expect("opens");
        folder
            .write_file(Path::new("sub/a.txt"), b"a")
            .expect("written");
        // another process adds a file below the folder the sink made, and one beside it
        fs::write(out.join("sub/foreign.txt"), b"f").expect("a foreign file");
        fs::write(out.join("foreign-top.txt"), b"t").expect("a foreign file");
        // dropped without finish
    }
    assert!(
        !out.join("sub/a.txt").exists(),
        "what the sink wrote is gone"
    );
    assert_eq!(text(&out.join("sub/foreign.txt")), "f");
    assert_eq!(text(&out.join("foreign-top.txt")), "t");
}

#[test]
fn a_device_node_is_refused_before_it_is_opened() {
    assert_eq!(
        why(passed(Path::new("/dev/null"), 10)),
        Some(RefusedReason::WrongKind)
    );
}
