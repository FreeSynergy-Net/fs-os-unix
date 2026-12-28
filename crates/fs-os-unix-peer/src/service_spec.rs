//! The spec of a packaged service: the names and paths of ONE installed service, read as data from its `service.toml`.
//!
//! Pattern: Value Object with a checked constructor - every name is a plain name and every path is absolute and clean, so the
//! texts made from a spec (unit, sysusers, config) can never carry a space, a quote, a `%`, a `$` or a line break of the data.
//! The spec is data of the package: the one place of the values, typed nowhere else.

use std::path::Path;

use crate::service_data::{is_refused_name, place, roots};

/// The longest name of a user, a group or a unit, in bytes.
pub const NAME_MAX: usize = 32;

/// The most bytes a path of a spec may have.
pub const PATH_MAX: usize = 255;

/// Why a service spec is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceSpecError {
    /// The text is not TOML.
    NotToml,
    /// The text has no table `[service]`.
    NoServiceTable,
    /// A key of the table is missing.
    Missing(&'static str),
    /// A key is not a text, or is not one of the keys of the spec.
    WrongKey(String),
    /// A name is not a plain name (a lower-case letter or `_`, then lower-case letters, digits, `-` or `_`; at most 32 bytes).
    NotAName(&'static str),
    /// A path is not an absolute, clean path of plain characters (letters, digits, `.`, `_`, `-`, `/`), or is the root itself.
    NotAPath(&'static str),
    /// The module name is not a plain name, so no service name can be derived from it.
    NotAModule,
    /// The derived service name is the account of the system or of another service (`data/refused-service-names.toml`).
    RefusedName(String),
    /// A name of the spec is not the service name derived from the module (`<prefix><module>`): a spec only asserts it.
    NameNotDerived(&'static str),
    /// A path of the spec is not the place derived from the service name (`data/service-roots.toml`): a spec only asserts it.
    PathNotPlaced(&'static str),
}

/// The names and paths of one installed service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    user: String,
    group: String,
    config_path: String,
    tls_dir: String,
    state_dir: String,
    static_dir: String,
}

/// The keys of the table `[service]`, in the order the spec holds them.
pub(crate) const KEYS: [&str; 6] = [
    "user",
    "group",
    "config_path",
    "tls_dir",
    "state_dir",
    "static_dir",
];

/// Whether `text` is a plain name of a user, a group or a unit.
#[must_use]
pub fn is_plain_name(text: &str) -> bool {
    let mut bytes = text.bytes();
    let first = matches!(bytes.next(), Some(b'a'..=b'z' | b'_'));
    first
        && text.len() <= NAME_MAX
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

/// Whether `text` is an absolute, clean path of plain characters that is not the root.
#[must_use]
pub fn is_plain_path(text: &str) -> bool {
    // Pure text rules, the same on every system: the paths of a service file are POSIX paths, never read through the host's own path type.
    let plain = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
    let clean = text.strip_prefix('/').is_some_and(|rest| {
        rest.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    });
    plain && clean && text.len() <= PATH_MAX && text.len() > 1
}

/// The service name of the package `module`: `<prefix><module>`, a plain name that is not an account of the system.
fn derived_name(module: &str) -> Result<String, ServiceSpecError> {
    let name = format!("{}{module}", roots().prefix);
    if !is_plain_name(&name) || module.is_empty() {
        return Err(ServiceSpecError::NotAModule);
    }
    if is_refused_name(&name) {
        return Err(ServiceSpecError::RefusedName(name));
    }
    Ok(name)
}

impl ServiceSpec {
    /// Reads the table `[service]` of a `service.toml` of the package `module`.
    ///
    /// The service name is DERIVED (`<prefix><module>`, `data/service-roots.toml`) and so are the places of its folders; the file only
    /// asserts them, so a spec cannot name `root`, another service or a folder such as `/etc` as its own.
    ///
    /// # Errors
    /// [`ServiceSpecError`] names the first key that is missing, is not a text, is not a plain name or path, is not the derived value,
    /// or an unknown key.
    pub fn parse(text: &str, module: &str) -> Result<Self, ServiceSpecError> {
        let derived = derived_name(module)?;
        let table: toml::Table = text.parse().map_err(|_| ServiceSpecError::NotToml)?;
        let service = table
            .get("service")
            .and_then(toml::Value::as_table)
            .ok_or(ServiceSpecError::NoServiceTable)?;
        if let Some(extra) = service.keys().find(|key| !KEYS.contains(&key.as_str())) {
            return Err(ServiceSpecError::WrongKey(extra.clone()));
        }
        let get = |key: &'static str| -> Result<String, ServiceSpecError> {
            match service.get(key) {
                None => Err(ServiceSpecError::Missing(key)),
                Some(toml::Value::String(value)) => Ok(value.clone()),
                Some(_) => Err(ServiceSpecError::WrongKey(key.to_owned())),
            }
        };
        let name = |key: &'static str| {
            let value = get(key)?;
            if is_plain_name(&value) {
                Ok(value)
            } else {
                Err(ServiceSpecError::NotAName(key))
            }
        };
        let path = |key: &'static str| {
            let value = get(key)?;
            if is_plain_path(&value) {
                Ok(value)
            } else {
                Err(ServiceSpecError::NotAPath(key))
            }
        };
        let spec = Self {
            user: name("user")?,
            group: name("group")?,
            config_path: path("config_path")?,
            tls_dir: path("tls_dir")?,
            state_dir: path("state_dir")?,
            static_dir: path("static_dir")?,
        };
        spec.assert_derived(&derived)?;
        Ok(spec)
    }

    /// Whether every name and path is the one derived from the service name.
    fn assert_derived(&self, derived: &str) -> Result<(), ServiceSpecError> {
        let places = roots();
        for (key, value) in [("user", &self.user), ("group", &self.group)] {
            if is_refused_name(value) {
                return Err(ServiceSpecError::RefusedName(value.clone()));
            }
            if value != derived {
                return Err(ServiceSpecError::NameNotDerived(key));
            }
        }
        let checks = [
            ("state_dir", &self.state_dir, place(&places.state, derived)),
            ("tls_dir", &self.tls_dir, place(&places.tls, derived)),
            (
                "static_dir",
                &self.static_dir,
                place(&places.static_files, derived),
            ),
        ];
        for (key, value, wanted) in checks {
            if *value != wanted {
                return Err(ServiceSpecError::PathNotPlaced(key));
            }
        }
        let config_dir = place(&places.config_dir, derived);
        let in_config_dir = Path::new(&self.config_path).parent() == Some(Path::new(&config_dir));
        if !in_config_dir {
            return Err(ServiceSpecError::PathNotPlaced("config_path"));
        }
        Ok(())
    }

    /// The user the service runs as.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The group the service runs as.
    #[must_use]
    pub fn group(&self) -> &str {
        &self.group
    }

    /// The rendered configuration file.
    #[must_use]
    pub fn config_path(&self) -> &str {
        &self.config_path
    }

    /// The folder of the certificate chain (and the key the vault writes).
    #[must_use]
    pub fn tls_dir(&self) -> &str {
        &self.tls_dir
    }

    /// The state folder (data and backups): the one folder the service may write.
    #[must_use]
    pub fn state_dir(&self) -> &str {
        &self.state_dir
    }

    /// The static files of the package, read only.
    #[must_use]
    pub fn static_dir(&self) -> &str {
        &self.static_dir
    }

    /// The value of the key `key` of the table, or `None` for a key the spec does not have.
    #[must_use]
    pub(crate) fn value_of(&self, key: &str) -> Option<&str> {
        match key {
            "user" => Some(&self.user),
            "group" => Some(&self.group),
            "config_path" => Some(&self.config_path),
            "tls_dir" => Some(&self.tls_dir),
            "state_dir" => Some(&self.state_dir),
            "static_dir" => Some(&self.static_dir),
            _ => None,
        }
    }
}
