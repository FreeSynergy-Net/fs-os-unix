//! No `Cargo.toml` of this repo names a dependency by an ABSOLUTE path: such a head runs on one machine only and collides with the
//! checkout of a neighbour.
//!
//! Pattern: Specification (a rule of the gate as a test, §7a.14). A relative `[patch]` to a neighbour checkout is allowed while the
//! crates are not on the registry; it is removed before any push.

use std::fs;
use std::path::Path;

fn manifests(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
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

#[test]
fn no_cargo_toml_names_an_absolute_path() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    manifests(&root, &mut files);
    assert!(files.len() >= 2, "the scan did not find the manifests");
    for file in files {
        let text = fs::read_to_string(&file).expect("a manifest");
        assert!(
            !text.contains("path = \"/"),
            "{} names an absolute path",
            file.display()
        );
    }
}
