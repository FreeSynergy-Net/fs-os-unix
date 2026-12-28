//! The distro of a Linux system: ONE handle-based read of the root-owned `/usr/lib/os-release`.
//!
//! Pattern: Specification + Null Object - the distro only CHOOSES among the compiled tool lists of the node, it never widens one
//! (every tool is still judged on the system floor), and anything that is not plainly known is `None`, which the node answers as
//! `Away(UnknownDistro)`. Rules: the path is judged by handle under the data floor (root owns the whole way, nobody else can write
//! it, no link anywhere); the file is read once from that handle under a bound of [`MAX_BYTES`]; only `ID` and `ID_LIKE` are looked
//! at, their words must be plain (`[a-z0-9._-]`); a repeated key, an unplain word or an unknown id is "unknown". The admin-overridable
//! `/etc/os-release` is never read: it is no part of a security floor.

use std::io::Read as _;
use std::path::Path;

use crate::trusted_floor::Floor;
use crate::trusted_open::reopen_for_read;
use crate::trusted_path::{Target, check_trusted_path};

/// The one file the distro is read from.
pub(crate) const OS_RELEASE: &str = "/usr/lib/os-release";

/// The most bytes the file may have (the smaller bound of the two advisors).
pub(crate) const MAX_BYTES: u64 = 4096;

/// The distros the node has a tool list for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Distro {
    Fedora,
    Debian,
    Arch,
}

impl Distro {
    /// The package tools of this distro (paths of real files: a link is never trusted).
    pub(crate) fn package_tools(self) -> &'static [&'static str] {
        match self {
            Self::Fedora => &["/usr/bin/rpm", "/usr/bin/dnf5"],
            Self::Debian => &["/usr/bin/dpkg", "/usr/bin/apt-get"],
            Self::Arch => &["/usr/bin/pacman"],
        }
    }

    fn of_word(word: &str) -> Option<Self> {
        match word {
            "fedora" => Some(Self::Fedora),
            "debian" => Some(Self::Debian),
            "arch" => Some(Self::Arch),
            _ => None,
        }
    }
}

/// The distro of this system, or `None` for anything unknown, unreadable or hostile.
pub(crate) fn this_distro() -> Option<Distro> {
    distro_at(Path::new(OS_RELEASE))
}

pub(crate) fn distro_at(path: &Path) -> Option<Distro> {
    let floor = Floor::data_file(path);
    let facts = check_trusted_path(path, &floor, Target::RegularFile).ok()?;
    distro_of_file(reopen_for_read(facts.handle()).ok()?)
}

/// Reads the judged file once under the bound and parses it.
pub(crate) fn distro_of_file(file: impl std::io::Read) -> Option<Distro> {
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    parse(std::str::from_utf8(&bytes).ok()?)
}

fn plain(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 64
        && word.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The value of a line: plain, or inside one pair of quotes.
fn value_of(raw: &str) -> &str {
    let raw = raw.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = raw.strip_prefix(quote).and_then(|r| r.strip_suffix(quote)) {
            return inner;
        }
    }
    raw
}

pub(crate) fn parse(text: &str) -> Option<Distro> {
    let (mut id, mut like): (Option<&str>, Option<&str>) = (None, None);
    for line in text.lines() {
        let slot = if let Some(rest) = line.strip_prefix("ID=") {
            (&mut id, rest)
        } else if let Some(rest) = line.strip_prefix("ID_LIKE=") {
            (&mut like, rest)
        } else {
            continue;
        };
        if slot.0.replace(value_of(slot.1)).is_some() {
            return None; // a repeated key is hostile or broken
        }
    }
    let id = id?;
    let words: Vec<&str> = like.map_or_else(Vec::new, |like| like.split(' ').collect());
    if !plain(id) || !words.iter().all(|word| plain(word)) {
        return None;
    }
    // a derivative names its parent in ID_LIKE: the first known word
    Distro::of_word(id).or_else(|| words.into_iter().find_map(Distro::of_word))
}
