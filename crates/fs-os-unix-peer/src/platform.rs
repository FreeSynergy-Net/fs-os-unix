//! The platform words of the OS tree and the machine's architecture words, read from data.
//!
//! Pattern: Registry as data (one strict text file, `data/platform-words.txt`, parsed once) + Composite lookup (a node's chain runs
//! from the node up its parents). The words are two attributes, `arch` and a node name of the tree, never one joined string; a
//! foreign triple is accepted only through a row that maps it to those two words (plus the ABI, which is an artifact requirement and
//! not a platform word); nothing here guesses a word from a string. The machine's own architecture is the row whose Rust word equals
//! the build's `std::env::consts::ARCH`.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The data of the words (the one file of the crate that names them).
const DATA: &str = include_str!("../data/platform-words.txt");

/// A foreign triple mapped to the two attributes of a platform; the ABI is a requirement of the artifact, not part of a platform word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TripleRow<'a> {
    /// The architecture word.
    pub arch: &'a str,
    /// The node name of the OS tree.
    pub node: &'a str,
    /// The libc or runtime the binary was built for (`gnu`, `musl`, `msvc`, `ohos`), `None` when the row names none.
    pub abi: Option<&'a str>,
}

/// Why the data of the words is refused (only a build with a broken data file meets it; a row proves the shipped file is whole).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WordsError {
    /// The 1-based line of the data.
    pub line: usize,
    /// What is wrong with it.
    pub reason: &'static str,
}

/// The platform words: the OS tree, the architecture words, their foreign spellings and the triple rows.
#[derive(Debug)]
pub struct PlatformWords {
    /// Node name -> parent node name (`None` = a root of the tree).
    nodes: HashMap<String, Option<String>>,
    /// Architecture word -> the Rust word of the same machine.
    archs: HashMap<String, String>,
    /// Foreign spelling -> architecture word.
    aliases: HashMap<String, String>,
    /// Foreign triple -> (arch, node, abi).
    triples: HashMap<String, (String, String, Option<String>)>,
}

impl PlatformWords {
    /// The words of this crate, parsed once.
    ///
    /// # Panics
    /// Never on a shipped build: a row proves the data parses.
    #[must_use]
    pub fn standard() -> &'static PlatformWords {
        static WORDS: OnceLock<PlatformWords> = OnceLock::new();
        WORDS.get_or_init(|| Self::parse(DATA).expect("the shipped platform words are whole"))
    }

    /// Reads the data strictly: a row of an unknown kind, a wrong word count, a word defined twice, a parent, architecture or node
    /// that no earlier row defines, or a bad character is refused. Blank lines and `#` lines are skipped.
    ///
    /// # Errors
    /// [`WordsError`] names the line and the reason.
    pub(crate) fn parse(text: &str) -> Result<Self, WordsError> {
        let mut words = PlatformWords {
            nodes: HashMap::new(),
            archs: HashMap::new(),
            aliases: HashMap::new(),
            triples: HashMap::new(),
        };
        for (index, line) in text.lines().enumerate() {
            let at = |reason| WordsError {
                line: index + 1,
                reason,
            };
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.iter().any(|p| !word_ok(p)) {
                return Err(at(
                    "a word is empty or has a character outside a-z 0-9 _ - .",
                ));
            }
            match parts.as_slice() {
                ["node", name, parent] => {
                    let parent = match *parent {
                        "-" => None,
                        p if words.nodes.contains_key(p) => Some(p.to_owned()),
                        _ => return Err(at("the parent is not defined by an earlier row")),
                    };
                    if words.nodes.insert((*name).to_owned(), parent).is_some() {
                        return Err(at("the node is defined twice"));
                    }
                }
                ["arch", word, rust] => {
                    if words.taken(word)
                        || words
                            .archs
                            .insert((*word).to_owned(), (*rust).to_owned())
                            .is_some()
                    {
                        return Err(at("the architecture word is defined twice"));
                    }
                }
                ["alias", word, arch] => {
                    if !words.archs.contains_key(*arch) {
                        return Err(at("the alias names an architecture no earlier row defines"));
                    }
                    if words.taken(word) {
                        return Err(at("the alias is defined twice"));
                    }
                    words.aliases.insert((*word).to_owned(), (*arch).to_owned());
                }
                ["triple", triple, arch, node, abi] => {
                    if !words.archs.contains_key(*arch) {
                        return Err(at(
                            "the triple names an architecture no earlier row defines",
                        ));
                    }
                    if !words.nodes.contains_key(*node) {
                        return Err(at("the triple names a node no earlier row defines"));
                    }
                    let abi = (*abi != "-").then(|| (*abi).to_owned());
                    let row = ((*arch).to_owned(), (*node).to_owned(), abi);
                    if words.triples.insert((*triple).to_owned(), row).is_some() {
                        return Err(at("the triple is defined twice"));
                    }
                }
                _ => return Err(at("an unknown kind of row or a wrong number of words")),
            }
        }
        Ok(words)
    }

    /// Whether `word` is already an architecture word or an alias.
    fn taken(&self, word: &str) -> bool {
        self.archs.contains_key(word) || self.aliases.contains_key(word)
    }

    /// Whether `name` is a node of the OS tree.
    #[must_use]
    pub fn is_node(&self, name: &str) -> bool {
        self.nodes.contains_key(name)
    }

    /// The node and its parents, the node first (`fedora`, `linux`, `unix`); `None` for a name that is no node.
    #[must_use]
    pub fn chain(&self, node: &str) -> Option<Vec<&str>> {
        let mut chain = Vec::new();
        let mut at = self.nodes.get_key_value(node)?;
        loop {
            chain.push(at.0.as_str());
            match at.1 {
                Some(parent) => at = self.nodes.get_key_value(parent.as_str())?,
                None => return Some(chain),
            }
        }
    }

    /// Whether `word` may be the platform of an artifact: a node of the tree that is not the root. The root `os` is the node of a
    /// family without parts, never a platform: it would be a second way to say "fits any machine" (an absent platform says that, and
    /// only for formats that say so).
    #[must_use]
    pub fn is_artifact_platform(&self, word: &str) -> bool {
        matches!(self.nodes.get(word), Some(Some(_)))
    }

    /// Whether an artifact of node `artifact` fits a machine of node `machine`: the same node or one of its parents, never the root
    /// (see [`PlatformWords::is_artifact_platform`]). Two names that are no nodes never fit.
    #[must_use]
    pub fn node_fits(&self, artifact: &str, machine: &str) -> bool {
        self.is_artifact_platform(artifact)
            && self
                .chain(machine)
                .is_some_and(|chain| chain.contains(&artifact))
    }

    /// The architecture word of `word`, which may be a foreign spelling (`amd64` gives `x86_64`); `None` when it is neither.
    #[must_use]
    pub fn arch(&self, word: &str) -> Option<&str> {
        if let Some((arch, _)) = self.archs.get_key_value(word) {
            return Some(arch.as_str());
        }
        self.aliases.get(word).map(String::as_str)
    }

    /// The two attributes of a foreign triple; `None` when no row maps it (a triple is never guessed).
    #[must_use]
    pub fn triple(&self, triple: &str) -> Option<TripleRow<'_>> {
        let (arch, node, abi) = self.triples.get(triple)?;
        Some(TripleRow {
            arch,
            node,
            abi: abi.as_deref(),
        })
    }

    /// The architecture word of the machine this build runs on, by the row whose Rust word is `std::env::consts::ARCH`; `None` for
    /// an architecture no row names (then nothing fits: equal architecture only).
    #[must_use]
    pub fn this_arch(&self) -> Option<&str> {
        self.archs
            .iter()
            .find(|(_, rust)| rust.as_str() == std::env::consts::ARCH)
            .map(|(arch, _)| arch.as_str())
    }
}

/// A word of the data: non-empty, lower-case letters, digits, `_`, `-`, `.`.
fn word_ok(word: &str) -> bool {
    !word.is_empty()
        && word.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
}
