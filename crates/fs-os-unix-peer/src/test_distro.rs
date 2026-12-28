//! Rows of the distro read: what is plain is known, everything else is unknown (the node answers `Away`).
//!
//! Pattern: Specification rows - the parse and the bounded read run on text and temporary files; the judgement of the PATH (link,
//! owner, writable, missing) runs against places this process can make, which root does not own, so each of them must be refused.

use std::io::Cursor;
use std::path::Path;

use crate::distro::{Distro, MAX_BYTES, distro_at, distro_of_file, parse, this_distro};
use crate::{Answer, AwayReason, Refusal, this_node};

#[test]
fn the_three_distros_are_known_by_their_id() {
    assert_eq!(parse("NAME=Fedora\nID=fedora\n"), Some(Distro::Fedora));
    assert_eq!(parse("ID=debian\n"), Some(Distro::Debian));
    assert_eq!(parse("ID=\"arch\"\nBUILD_ID=rolling\n"), Some(Distro::Arch));
}

#[test]
fn a_derivative_is_known_by_the_first_known_word_of_id_like() {
    assert_eq!(parse("ID=ubuntu\nID_LIKE=debian\n"), Some(Distro::Debian));
    assert_eq!(parse("ID=manjaro\nID_LIKE=\"arch\"\n"), Some(Distro::Arch));
    assert_eq!(parse("ID=rhel\nID_LIKE=\"fedora\"\n"), Some(Distro::Fedora));
}

#[test]
fn an_unknown_missing_or_hostile_id_is_unknown() {
    for text in [
        "",
        "NAME=Fedora\n",
        "ID=alpine\n",
        "ID=Fedora\n",
        "ID=fedora ; rm\n",
        "ID=fed\0ora\n",
        "ID=\n",
        "ID=fedora\nID=debian\n",
        "ID=fedora\nID_LIKE=debian$(x)\n",
        "ID=alpine\nID_LIKE=\"nix debian\"\nID_LIKE=arch\n",
        "ID=a/b\n",
    ] {
        assert_eq!(parse(text), None, "{text:?}");
    }
}

#[test]
fn only_id_and_id_like_count() {
    assert_eq!(parse("NAME=fedora\nVARIANT_ID=fedora\nHOME_URL=x\n"), None);
    assert_eq!(parse("ID_LIKE=fedora\n"), None, "no ID at all");
}

#[test]
fn a_file_over_the_bound_is_unknown_and_one_at_the_bound_is_read() {
    let mut text = String::from("ID=fedora\n#");
    let bound = usize::try_from(MAX_BYTES).expect("a small bound");
    text.push_str(&"x".repeat(bound - text.len()));
    assert_eq!(text.len(), bound);
    assert_eq!(
        distro_of_file(Cursor::new(text.clone())),
        Some(Distro::Fedora)
    );
    text.push('x');
    assert_eq!(distro_of_file(Cursor::new(text)), None);
    assert_eq!(
        distro_of_file(Cursor::new(vec![0xff, 0xfe])),
        None,
        "not text"
    );
}

#[test]
fn a_missing_file_a_person_owned_file_and_a_link_are_unknown() {
    let folder = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("a folder");
    let mine = folder.path().join("os-release");
    std::fs::write(&mine, "ID=fedora\n").expect("a file");
    let link = folder.path().join("link");
    std::os::unix::fs::symlink("/usr/lib/os-release", &link).expect("a link");
    assert_eq!(distro_at(&folder.path().join("none")), None);
    assert_eq!(distro_at(&mine), None, "this person owns the way");
    assert_eq!(distro_at(&link), None);
    assert_eq!(distro_at(Path::new("/etc/os-release-not-there")), None);
    assert_eq!(distro_at(Path::new("relative")), None);
}

#[test]
fn the_real_file_is_known_or_unknown_and_the_node_agrees() {
    let tool = this_node()
        .trusted_program()
        .trust_tool(Path::new("/usr/bin/pkexec"));
    match this_distro() {
        None => assert_eq!(away_of(&tool), Some(AwayReason::UnknownDistro)),
        Some(_) => assert_ne!(away_of(&tool), Some(AwayReason::UnknownDistro)),
    }
}

fn away_of<T>(answer: &Answer<T>) -> Option<AwayReason> {
    match answer {
        Err(Refusal::Away(reason)) => Some(*reason),
        _ => None,
    }
}
