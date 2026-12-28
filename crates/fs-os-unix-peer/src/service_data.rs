//! The data of the service files: the places of a packaged service, its name rule and the names that are never a service account.
//!
//! Pattern: Data table read once - both tables are files of `data/`, compiled in; a root or a refused name is changed there, never in a
//! source file. A broken table is a defect of the build and fails the row that reads it.

use std::sync::OnceLock;

const REFUSED: &str = include_str!("../data/refused-service-names.toml");
const ROOTS: &str = include_str!("../data/service-roots.toml");

/// The places and limits of a packaged service, from `data/service-roots.toml`.
pub(crate) struct Roots {
    pub(crate) prefix: String,
    pub(crate) state: String,
    pub(crate) config_dir: String,
    pub(crate) tls: String,
    pub(crate) static_files: String,
    pub(crate) address_families: Vec<String>,
    pub(crate) program_root: String,
}

fn text_of(table: &toml::Table, section: &str, key: &str) -> String {
    table
        .get(section)
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get(key))
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("data/service-roots.toml: [{section}] {key} is missing"))
        .to_owned()
}

/// The places of a service.
pub(crate) fn roots() -> &'static Roots {
    static ROOTS_ONCE: OnceLock<Roots> = OnceLock::new();
    ROOTS_ONCE.get_or_init(|| {
        let table: toml::Table = ROOTS.parse().expect("data/service-roots.toml is TOML");
        let families = table
            .get("unit")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("address_families"))
            .and_then(toml::Value::as_array)
            .expect("data/service-roots.toml: [unit] address_families is missing")
            .iter()
            .map(|v| v.as_str().expect("an address family is a text").to_owned())
            .collect();
        Roots {
            prefix: text_of(&table, "names", "prefix"),
            state: text_of(&table, "roots", "state"),
            config_dir: text_of(&table, "roots", "config_dir"),
            tls: text_of(&table, "roots", "tls"),
            static_files: text_of(&table, "roots", "static_files"),
            address_families: families,
            program_root: text_of(&table, "unit", "program_root"),
        }
    })
}

/// Whether `name` is the account of the system or of another service, which no packaged service may run as.
pub(crate) fn is_refused_name(name: &str) -> bool {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    NAMES
        .get_or_init(|| {
            let table: toml::Table = REFUSED
                .parse()
                .expect("data/refused-service-names.toml is TOML");
            table
                .get("names")
                .and_then(toml::Value::as_array)
                .expect("data/refused-service-names.toml: names is missing")
                .iter()
                .map(|v| v.as_str().expect("a name is a text").to_owned())
                .collect()
        })
        .iter()
        .any(|refused| refused == name)
}

/// A place of the data with `{service}` filled in.
pub(crate) fn place(template: &str, service: &str) -> String {
    template.replace("{service}", service)
}
