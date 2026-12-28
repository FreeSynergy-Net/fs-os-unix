//! Pattern: Test rows (the platform words: the tree, the architecture words, the triple rows and the strict reading).

use crate::PlatformWords;

fn words() -> &'static PlatformWords {
    PlatformWords::standard()
}

#[test]
fn the_tree_is_the_decided_shape() {
    let w = words();
    assert_eq!(
        w.chain("fedora"),
        Some(vec!["fedora", "linux", "unix", "os"])
    );
    assert_eq!(
        w.chain("android"),
        Some(vec!["android", "linux", "unix", "os"])
    );
    assert_eq!(w.chain("macos"), Some(vec!["macos", "apple", "unix", "os"]));
    assert_eq!(w.chain("ios"), Some(vec!["ios", "apple", "unix", "os"]));
    assert_eq!(w.chain("bsd"), Some(vec!["bsd", "unix", "os"]));
    for beside in ["windows", "harmony", "web"] {
        assert_eq!(
            w.chain(beside),
            Some(vec![beside, "os"]),
            "{beside} stands beside unix"
        );
    }
    assert_eq!(w.chain("gnu"), None, "an ABI is no platform word");
    assert_eq!(w.chain("x86_64"), None, "an architecture is no node");
}

#[test]
fn an_artifact_fits_its_own_node_or_a_parent_of_the_machine_and_nothing_else() {
    let w = words();
    assert!(w.node_fits("fedora", "fedora"));
    assert!(w.node_fits("linux", "fedora"));
    assert!(w.node_fits("unix", "fedora"));
    assert!(
        !w.node_fits("os", "fedora") && !w.node_fits("os", "windows"),
        "the root is no artifact platform"
    );
    assert!(
        !w.is_artifact_platform("os"),
        "os would be a second way to say independent"
    );
    assert!(
        w.is_artifact_platform("unix")
            && w.is_artifact_platform("windows")
            && w.is_artifact_platform("fedora")
    );
    assert!(!w.is_artifact_platform("x86_64") && !w.is_artifact_platform("gnu"));
    assert!(!w.node_fits("debian", "fedora"), "a sibling does not fit");
    assert!(
        !w.node_fits("fedora", "linux"),
        "a child does not fit its parent's machine"
    );
    assert!(!w.node_fits("linux", "windows"));
    assert!(!w.node_fits("nothing", "fedora") && !w.node_fits("fedora", "nothing"));
}

#[test]
fn architecture_words_and_their_foreign_spellings() {
    let w = words();
    for (spelling, arch) in [
        ("x86_64", "x86_64"),
        ("amd64", "x86_64"),
        ("x64", "x86_64"),
        ("arm64", "aarch64"),
        ("aarch64", "aarch64"),
        ("riscv64", "riscv64"),
        ("wasm32", "wasm32"),
    ] {
        assert_eq!(w.arch(spelling), Some(arch), "{spelling}");
    }
    assert_eq!(w.arch("sparc"), None);
    assert_eq!(w.arch("linux"), None, "a node is no architecture");
}

#[test]
fn the_machine_architecture_is_a_row_not_a_guess() {
    // every machine this crate is built and tested on has a row; a build on an unnamed architecture gets none (equal arch only)
    let rust = std::env::consts::ARCH;
    let expected = ["x86_64", "aarch64", "riscv64", "wasm32"].contains(&rust);
    assert_eq!(words().this_arch().is_some(), expected, "{rust}");
}

#[test]
fn a_triple_gives_two_attributes_and_the_abi_apart() {
    let w = words();
    let row = w.triple("x86_64-unknown-linux-gnu").unwrap();
    assert_eq!(
        (row.arch, row.node, row.abi),
        ("x86_64", "linux", Some("gnu"))
    );
    let musl = w.triple("x86_64-unknown-linux-musl").unwrap();
    assert_eq!(
        (musl.arch, musl.node),
        (row.arch, row.node),
        "glibc and musl are the same platform words"
    );
    assert_ne!(
        musl.abi, row.abi,
        "they differ only in the artifact requirement"
    );
    let win = w.triple("aarch64-pc-windows-msvc").unwrap();
    assert_eq!(
        (win.arch, win.node, win.abi),
        ("aarch64", "windows", Some("msvc"))
    );
    let app = w.triple("aarch64-apple-darwin").unwrap();
    assert_eq!((app.arch, app.node, app.abi), ("aarch64", "macos", None));
    assert_eq!(
        w.triple("x86_64-linux-gnu").unwrap().node,
        "linux",
        "the short spelling of the card"
    );
    assert_eq!(
        w.triple("x86_64-unknown-linux"),
        None,
        "an unmapped triple is never guessed"
    );
}

#[test]
fn every_row_of_the_shipped_data_points_at_words_that_exist() {
    let w = words();
    let text = include_str!("../data/platform-words.txt");
    let mut triples = 0;
    for line in text.lines().filter(|l| l.starts_with("triple ")) {
        let triple = line.split(' ').nth(1).unwrap();
        let row = w.triple(triple).unwrap();
        assert!(
            w.arch(row.arch).is_some() && w.is_node(row.node),
            "{triple}"
        );
        assert!(
            !w.is_node(row.abi.unwrap_or("-")),
            "an ABI is never a node: {triple}"
        );
        triples += 1;
    }
    assert!(triples >= 20);
}

#[test]
fn the_node_of_this_build_is_a_node_of_the_tree() {
    let name = crate::this_node().name();
    assert!(words().is_node(name), "{name}");
}

#[test]
fn the_reading_is_strict() {
    let refuse = |text: &str| PlatformWords::parse(text).unwrap_err();
    assert_eq!(
        refuse("flavour a b").reason,
        "an unknown kind of row or a wrong number of words"
    );
    assert_eq!(
        refuse("node a").reason,
        "an unknown kind of row or a wrong number of words"
    );
    assert_eq!(refuse("node a -\nnode a -").line, 2);
    assert_eq!(
        refuse("node a b").reason,
        "the parent is not defined by an earlier row"
    );
    assert_eq!(
        refuse("node A -").reason,
        "a word is empty or has a character outside a-z 0-9 _ - ."
    );
    assert_eq!(
        refuse("node a  -").reason,
        "a word is empty or has a character outside a-z 0-9 _ - ."
    );
    assert_eq!(
        refuse("arch x y\narch x z").reason,
        "the architecture word is defined twice"
    );
    assert_eq!(
        refuse("arch x y\nalias x x").reason,
        "the alias is defined twice"
    );
    assert_eq!(
        refuse("alias a x").reason,
        "the alias names an architecture no earlier row defines"
    );
    assert_eq!(
        refuse("node n -\ntriple t x n -").reason,
        "the triple names an architecture no earlier row defines"
    );
    assert_eq!(
        refuse("arch x y\ntriple t x n -").reason,
        "the triple names a node no earlier row defines"
    );
    assert_eq!(
        refuse("arch x y\nnode n -\ntriple t x n -\ntriple t x n -").reason,
        "the triple is defined twice"
    );
    assert!(PlatformWords::parse("# only a comment\n\n").is_ok());
}

/// The code nodes of `nodes.rs` read from its text (no cfg: every node is compiled on one system or another): (type, name, the node
/// it delegates to, `None` for the shared Unix node that delegates to nobody).
fn code_nodes() -> Vec<(String, String, Option<&'static str>)> {
    let text = include_str!("nodes.rs");
    // the node a code node takes its shared parts from: `inherit_unix!(T)` = unix, `inherit_linux!(T)` = linux
    let inherits: Vec<(&str, &'static str)> = text
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("inherit_unix!(")
                .and_then(|r| r.strip_suffix(");"))
                .map(|ty| (ty, "unix"))
                .or_else(|| {
                    l.strip_prefix("inherit_linux!(")
                        .and_then(|r| r.strip_suffix(");"))
                        .map(|ty| (ty, "linux"))
                })
        })
        .collect();
    text.lines()
        .filter_map(|l| {
            let inner = l.trim().strip_prefix("os_node!(")?.strip_suffix(");")?;
            let (ty, name) = inner.split_once(", ")?;
            let name = name.trim_matches('"');
            let parent = inherits
                .iter()
                .find(|(inherited, _)| *inherited == ty)
                .map(|(_, parent)| *parent);
            Some((ty.to_owned(), name.to_owned(), parent))
        })
        .collect()
}

#[test]
fn every_code_node_is_a_data_node_and_never_contradicts_its_data_parent() {
    let w = words();
    let nodes = code_nodes();
    // the scan sees the nodes of nodes.rs (the unix, apple and linux node; the android and the other away stand-ins are in fs-os-contract), so a renamed macro cannot empty this row
    assert!(nodes.len() >= 3, "{nodes:?}");
    for (ty, name, delegates_to) in &nodes {
        let chain = w
            .chain(name)
            .unwrap_or_else(|| panic!("{ty} \"{name}\" is no node of the data"));
        match delegates_to {
            // the shared Unix node delegates to nobody: its only parent in the data is the root `os` (the RootNode)
            None => assert_eq!(chain, vec![name.as_str(), "os"], "{name}"),
            // a node delegates to an ANCESTOR in the data (it may skip a level, never name a node outside its chain)
            Some(parent) => assert!(
                chain[1..].contains(parent),
                "{name} delegates to {parent}, its chain is {chain:?}"
            ),
        }
    }
}

#[test]
fn the_nodes_that_skip_a_level_are_named_here() {
    // a code node that delegates to a farther ancestor than its data parent skips the level between: only these may, each is a card
    let skipping: Vec<String> = code_nodes()
        .into_iter()
        .filter_map(|(_, name, delegates_to)| {
            let chain = words().chain(&name)?;
            (delegates_to? != chain[1]).then_some(name)
        })
        .collect();
    // no node skips a level: android delegates to the linux node like the tree says
    assert!(skipping.is_empty(), "{skipping:?}");
}
