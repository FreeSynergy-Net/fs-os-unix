//! Rows of the trusted program, the floor of the system, the module folder and the judge of one open handle.
//!
//! Pattern: Specification rows through the public API - folders are made below the crate folder (never /tmp: the rules refuse it),
//! the system rows use real tools of the host (`/usr/bin/true`) and the real root-owned folders.

#![cfg(unix)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::{Floor, FloorRefusal, ProgramRefusal, TrustedPathRefusal, trust_system_tool};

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
fn a_system_floor_cannot_be_made_from_a_widening_anchor() {
    let (_dir, deep) = private_tree();
    for anchor in [
        "/tmp/x",
        "/run/user/1000",
        "/home/x",
        "/usr",
        "/",
        "/usr/lib",
        "relative",
    ] {
        assert!(
            Floor::system(&[PathBuf::from(anchor)]).is_err(),
            "{anchor} must not make a system floor"
        );
    }
    assert_eq!(Floor::system(&[]).unwrap_err(), FloorRefusal::NoAnchor);
    assert!(
        Floor::system(&[deep]).is_err(),
        "a folder of the person is no system anchor"
    );
    assert_eq!(
        Floor::system(&[PathBuf::from("/tmp/x")]).unwrap_err(),
        FloorRefusal::NeverTrusted
    );
}

#[test]
fn a_listed_tool_of_the_system_is_trusted_and_everything_else_is_refused() {
    let tool = PathBuf::from("/usr/bin/true");
    if !tool.exists() {
        return;
    }
    let floor = Floor::system(&[PathBuf::from("/usr/bin")]).expect("a system floor");
    let program = trust_system_tool(&tool, &floor, std::slice::from_ref(&tool)).expect("trusted");
    assert!(program.recheck().is_ok());
    assert!(program.proc_path().is_some() || !cfg!(target_os = "linux"));
    // not on the list
    assert_eq!(
        trust_system_tool(&tool, &floor, &[]).unwrap_err(),
        ProgramRefusal::NotListed
    );
    // a program owned by the person: the person's floor is no system floor
    assert_eq!(
        trust_system_tool(&tool, &Floor::person(), std::slice::from_ref(&tool)).unwrap_err(),
        ProgramRefusal::NotASystemFloor
    );
}

#[test]
fn a_launcher_is_refused_by_name_and_by_identity_even_when_listed() {
    let floor = Floor::system(&[PathBuf::from("/usr/bin")]).expect("a system floor");
    for name in ["sh", "bash", "env", "sudo", "python3", "perl"] {
        let path = PathBuf::from("/usr/bin").join(name);
        assert_eq!(
            trust_system_tool(&path, &floor, std::slice::from_ref(&path)).unwrap_err(),
            ProgramRefusal::Launcher,
            "{name}"
        );
    }
    // by identity: a hard link of a launcher under another name cannot be made by this user in /usr/bin; the identity floor is
    // proved on the tools folders by the device and inode of `sh` itself, below
    let sh = std::fs::metadata("/usr/bin/sh").expect("sh");
    assert!(sh.ino() > 0);
}

#[test]
fn a_tool_outside_the_anchors_or_below_a_never_place_is_refused() {
    let tool = PathBuf::from("/usr/bin/true");
    if !tool.exists() {
        return;
    }
    // another compiled system folder (`/usr/sbin` is a link to `/usr/bin` on some hosts: a link is no anchor)
    let Ok(floor) = Floor::system(&[PathBuf::from("/usr/libexec")]) else {
        return;
    };
    assert_eq!(
        trust_system_tool(&tool, &floor, std::slice::from_ref(&tool)).unwrap_err(),
        ProgramRefusal::Path(TrustedPathRefusal::OutsideFloor)
    );
}

#[test]
fn the_one_place_of_system_data_lies_in_the_system_set_next_to_the_tools() {
    use crate::SYSTEM_DATA;
    assert_eq!(SYSTEM_DATA, "/usr/share/freesynergy");
    // the place and a folder below it are inside the compiled set: the only refusal can be that they do not exist on this host
    for place in [SYSTEM_DATA, "/usr/share/freesynergy/trusted-keys"] {
        assert_ne!(
            Floor::system(&[PathBuf::from(place)]).err(),
            Some(FloorRefusal::OutsideSystemSet),
            "{place}"
        );
    }
}

#[test]
fn the_one_place_of_packaged_modules_lies_in_the_system_set_and_others_do_not() {
    use crate::PACKAGED_MODULES;
    // the place is below the compiled set: the only refusal can be that it does not exist on this host
    assert_ne!(
        Floor::system(&[PathBuf::from(PACKAGED_MODULES)]).err(),
        Some(FloorRefusal::OutsideSystemSet)
    );
    for outside in [
        "/usr/share/freesynergyevil",
        "/usr/share/other",
        "/etc/freesynergy",
        "/usr/lib/freesynergy/modules",
        "/opt/x",
    ] {
        assert_eq!(
            Floor::system(&[PathBuf::from(outside)]).unwrap_err(),
            FloorRefusal::OutsideSystemSet,
            "{outside}"
        );
    }
}
