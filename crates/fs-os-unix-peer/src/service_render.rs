//! The render of a config template: `${service:<key>}` is replaced from the spec, `${vault:<ref>}` stays a placeholder.
//!
//! Pattern: Template substitution in ONE pass - a value that was put in is never read again, so a value cannot bring a placeholder
//! of its own. A secret is never in the text made here: the vault placeholders are listed, and only the vault fills them later.

use crate::service_spec::ServiceSpec;

/// Why a template is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenderError {
    /// `${` without a closing `}` in the same line.
    Unclosed,
    /// A placeholder of a kind that is not `service` or `vault`.
    UnknownKind(String),
    /// `${service:<key>}` with a key the spec does not have.
    UnknownKey(String),
    /// A vault reference that is empty or has a character outside letters, digits, `-`, `_`, `.`, `/` and `#`.
    BadVaultRef(String),
    /// A vault placeholder in a text that must never name the vault (a unit or a sysusers file).
    VaultNotAllowed(String),
}

/// A rendered text and the vault references it still holds (the vault fills them, never this crate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The text with every `${service:...}` replaced.
    pub text: String,
    /// The references of the `${vault:...}` placeholders left in the text, in order of appearance.
    pub vault_refs: Vec<String>,
}

fn vault_ref_is_plain(reference: &str) -> bool {
    !reference.is_empty()
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'#'))
}

/// Renders `template` against `spec`.
///
/// # Errors
/// [`RenderError`]: an unclosed or unknown placeholder, an unknown key, a bad vault reference.
pub fn render_config(template: &str, spec: &ServiceSpec) -> Result<Rendered, RenderError> {
    let mut text = String::with_capacity(template.len());
    let mut vault_refs = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        text.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find(['}', '\n'])
            .filter(|&at| after.as_bytes()[at] == b'}')
            .ok_or(RenderError::Unclosed)?;
        let inner = &after[..end];
        let (kind, name) = inner.split_once(':').unwrap_or((inner, ""));
        match kind {
            "service" => {
                let value = spec
                    .value_of(name)
                    .ok_or_else(|| RenderError::UnknownKey(name.to_owned()))?;
                text.push_str(value);
            }
            "vault" => {
                if !vault_ref_is_plain(name) {
                    return Err(RenderError::BadVaultRef(name.to_owned()));
                }
                vault_refs.push(name.to_owned());
                text.push_str("${vault:");
                text.push_str(name);
                text.push('}');
            }
            other => return Err(RenderError::UnknownKind(other.to_owned())),
        }
        rest = &after[end + 1..];
    }
    text.push_str(rest);
    Ok(Rendered { text, vault_refs })
}

/// Renders a text that must not name the vault at all (an argument of the unit).
///
/// # Errors
/// [`RenderError::VaultNotAllowed`] on a vault placeholder, else as [`render_config`].
pub fn render_plain(template: &str, spec: &ServiceSpec) -> Result<String, RenderError> {
    let rendered = render_config(template, spec)?;
    match rendered.vault_refs.into_iter().next() {
        Some(reference) => Err(RenderError::VaultNotAllowed(reference)),
        None => Ok(rendered.text),
    }
}
