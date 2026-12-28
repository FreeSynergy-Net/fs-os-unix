//! Rows of the floor of root's own state (`/var/lib/freesynergy`): strict like the system, but no place a tool is trusted from.
//!
//! Pattern: Specification rows - the logic is run against real root-owned folders of the host (`/usr/share` stands in for the anchor,
//! because the real anchor does not exist on a build machine), and the real anchor is asked too.

use std::path::{Path, PathBuf};

use crate::trusted_floor::STATE_ANCHOR;
use crate::{
    Floor, FloorRefusal, ProgramRefusal, Target, TrustedPathRefusal, check_trusted_path,
    trust_system_tool,
};

/// A root-owned folder of the host that stands in for the anchor: the first of a few well-known system folders that the strict floor of state accepts
/// (a build machine differs in who owns or can write one of them). If none is accepted the row fails and says what each one was refused with.
fn anchor() -> PathBuf {
    let candidates = ["/usr/share", "/usr/lib", "/usr/include", "/usr/src"];
    let mut refused = Vec::new();
    for candidate in candidates {
        match Floor::root_state_at(Path::new(candidate)) {
            Ok(_) => return PathBuf::from(candidate),
            Err(why) => refused.push(format!("{candidate}: {why:?}")),
        }
    }
    panic!("a root-owned anchor: none of the system folders is accepted ({refused:?})");
}

fn floor() -> Floor {
    Floor::root_state_at(&anchor()).expect("a root-owned anchor")
}

#[test]
fn a_root_owned_folder_below_the_anchor_is_trusted() {
    let below = anchor();
    let below = std::fs::read_dir(&below)
        .expect("the anchor can be listed")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir() && !path.is_symlink())
        .expect("a folder below the anchor");
    assert!(check_trusted_path(&below, &floor(), Target::Folder).is_ok());
}

#[test]
fn a_path_outside_the_anchor_is_refused_even_when_root_owns_it() {
    assert_eq!(
        check_trusted_path(Path::new("/usr/bin"), &floor(), Target::Folder).err(),
        Some(TrustedPathRefusal::OutsideFloor)
    );
}

#[test]
fn an_anchor_the_person_owns_makes_no_floor() {
    let mine: PathBuf = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .expect("a folder")
        .keep();
    let refusal = Floor::root_state_at(&mine).err();
    std::fs::remove_dir_all(&mine).expect("cleaned");
    assert_eq!(refusal, Some(FloorRefusal::AnchorNotTrusted));
}

#[test]
fn the_floor_of_state_is_no_floor_of_a_tool_so_no_program_is_trusted_from_it() {
    let floor = floor();
    assert!(!floor.is_system());
    let listed = [PathBuf::from("/usr/bin/true")];
    assert_eq!(
        trust_system_tool(Path::new("/usr/bin/true"), &floor, &listed).err(),
        Some(ProgramRefusal::NotASystemFloor)
    );
}

#[test]
fn the_real_anchor_is_a_floor_only_where_root_made_the_folder() {
    let there = Path::new(STATE_ANCHOR).exists();
    let made = Floor::root_state();
    if there {
        // a machine that has it: it must be root's and closed, else it is refused
        assert!(made.is_ok() || made == Err(FloorRefusal::AnchorNotTrusted));
    } else {
        assert_eq!(made, Err(FloorRefusal::AnchorNotTrusted));
    }
}
