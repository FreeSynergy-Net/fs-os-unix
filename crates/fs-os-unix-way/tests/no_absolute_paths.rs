//! No `Cargo.toml` of this repo names a dependency by an ABSOLUTE path: such a head runs on one machine only and collides with the
//! checkout of a neighbour. A tree has no `[patch]` with a path and no `.cargo/config.toml` either, unless it is a LOCAL working tree
//! (env `FS_LOCAL_TREE=1`, set by a person at a local checkout, never by a workflow): the gate fails closed, so CI runs it without being told.
//!
//! Pattern: Specification (a rule of the gate as a test, §7a.14). A relative `[patch]` to a neighbour checkout is allowed while the
//! crates are not on the registry; it is removed before any push. The predicates are plain functions, and the fixtures below prove
//! that each one can fail.

use std::fs;
use std::path::{Path, PathBuf};

fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a folder of the repo") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && name != ".git" {
                manifests(&path, out);
            }
        } else if name == "Cargo.toml" {
            out.push(path);
        }
    }
}

/// True when a line names a dependency path that starts at a filesystem root (Unix `/`, Windows `C:\` or `C:/`), with or without
/// spaces around the `=`.
fn names_absolute_path(text: &str) -> bool {
    text.lines().any(|line| {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(rest) = compact
            .split("path=\"")
            .nth(1)
            .or_else(|| compact.split("path='").nth(1))
        else {
            return false;
        };
        let bytes = rest.as_bytes();
        rest.starts_with('/')
            || rest.starts_with('\\')
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/'))
    })
}

/// True when a `[patch...]` table of the manifest holds a `path =` entry (a neighbour checkout).
fn patches_with_a_path(text: &str) -> bool {
    let mut in_patch = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_patch = line.starts_with("[patch");
        } else if in_patch && {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            compact.contains("path=\"") || compact.contains("path='")
        } {
            return true;
        }
    }
    false
}

/// True when a cargo config redirects crates or starts a program: a `paths` key, a `[patch*]` or `[source*]` table, or a key that
/// names a compiler, a wrapper, a linker or a runner. A config that only names the registry and the profiles (what every repo of
/// ours carries) is not one.
fn config_redirects_or_runs(text: &str) -> bool {
    const KEYS: [&str; 6] = [
        "paths",
        "rustc",
        "rustc-wrapper",
        "rustc-workspace-wrapper",
        "linker",
        "runner",
    ];
    text.lines().any(|line| {
        let compact: String = line
            .split('#')
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        compact.starts_with("[patch")
            || compact.starts_with("[source")
            || KEYS
                .iter()
                .any(|key| compact.starts_with(&format!("{key}=")))
    })
}

/// A local working tree says so (`FS_LOCAL_TREE=1`); anything else, CI included, is a tree that may be pushed.
fn local_tree() -> bool {
    std::env::var("FS_LOCAL_TREE").is_ok_and(|value| value == "1")
}

#[test]
fn no_cargo_toml_names_an_absolute_path() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    manifests(&root, &mut files);
    assert!(files.len() >= 2, "the scan did not find the manifests");
    for file in files {
        let text = fs::read_to_string(&file).expect("a manifest");
        assert!(
            !names_absolute_path(&text),
            "{} names an absolute path",
            file.display()
        );
    }
}

#[test]
fn a_tree_has_no_patch_with_a_path_and_no_cargo_config_unless_it_is_local() {
    if local_tree() {
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    manifests(&root, &mut files);
    for file in files {
        let text = fs::read_to_string(&file).expect("a manifest");
        assert!(
            !patches_with_a_path(&text),
            "{} patches a crate with a path",
            file.display()
        );
    }
    let config = root.join(".cargo/config.toml");
    if let Ok(text) = fs::read_to_string(&config) {
        assert!(
            !config_redirects_or_runs(&text),
            "a pushed tree holds a .cargo/config.toml that redirects crates or starts a program"
        );
    }
}

#[test]
fn fixtures_the_absolute_path_check_can_fail() {
    assert!(names_absolute_path("fs-x = { path = \"/home/a/fs-x\" }"));
    assert!(names_absolute_path("fs-x = { path=\"/home/a/fs-x\" }"));
    assert!(names_absolute_path(
        "fs-x = { path = \"C:\\\\work\\\\fs-x\" }"
    ));
    assert!(names_absolute_path("fs-x = { path = \"C:/work/fs-x\" }"));
    assert!(names_absolute_path("fs-x = { path = '/home/a/fs-x' }"));
    assert!(names_absolute_path("fs-x = {\tpath\t=\t\"/home/a/fs-x\" }"));
    assert!(!names_absolute_path("fs-x = { path = \"../fs-x\" }"));
    assert!(!names_absolute_path("fs-x = \"0.1.0\""));
}

#[test]
fn fixtures_the_patch_check_can_fail() {
    assert!(patches_with_a_path(
        "[patch.crates-io]\nfs-x = { path = \"../fs-x\" }\n"
    ));
    assert!(patches_with_a_path(
        "[patch.crates-io]\nfs-x = { path = '../fs-x' }\n"
    ));
    assert!(patches_with_a_path(
        "[patch.crates-io]\nfs-x = {\tpath\t=\t\"../fs-x\" }\n"
    ));
    assert!(!patches_with_a_path(
        "[dependencies]\nfs-x = { path = \"../fs-x\" }\n"
    ));
    assert!(!patches_with_a_path(
        "[patch.crates-io]\n[dependencies]\nfs-x = \"0.1.0\"\n"
    ));
}

#[test]
fn fixtures_the_config_check_can_fail() {
    for bad in [
        "paths = [\"../fs-x\"]\n",
        "paths=['../x']\n",
        "[patch.freesynergy]\nfs-x = { path = \"../x\" }\n",
        "[source.crates-io]\nreplace-with = \"mirror\"\n",
        "[build]\nrustc-wrapper = \"/tmp/w\"\n",
        "[build]\nrustc = \"/tmp/rustc\"\n",
        "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/ld\"\n",
        "[target.x]\nrunner = \"/tmp/run\"\n",
        "[build]\n\trustc-workspace-wrapper\t=\t\"/tmp/w\"\n",
    ] {
        assert!(config_redirects_or_runs(bad), "{bad}");
    }
    assert!(!config_redirects_or_runs(
        "[profile.dev]\ndebug = \"line-tables-only\"\n[registries.freesynergy]\nindex = \"https://github.com/FreeSynergy-Net/fs-crates\"\n# paths = [\"x\"] is only a comment\n"
    ));
}
