//! The systemd unit and the sysusers file of a packaged service, made as TEXT from a spec.
//!
//! Pattern: Builder of a closed text - every line is made from checked values (plain names, clean paths, arguments rendered from the
//! spec), so no value can add a line or a directive. Hardening is part of the text: the service gets no new privileges, a read-only
//! system, a private temp and device folder, and writes only its state folder.
//! Limits (documented, not hidden): the unit is made for a systemd with `ProtectSystem=strict`; the start order is `network-online`;
//! the open-files limit is 65536; the service is restarted after a failure, at most five times in a minute.

use crate::service_data::roots;
use crate::service_render::{RenderError, render_plain};
use crate::service_spec::{ServiceSpec, is_plain_name, is_plain_path};

/// Why a unit cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnitError {
    /// The unit name is not a plain name.
    NotAName,
    /// The program is not an absolute, clean path of plain characters.
    NotAProgram,
    /// The description has a character outside letters, digits, space, `-`, `_`, `.`, `,` or is empty or longer than 80 bytes.
    NotADescription,
    /// An argument is empty or has a space, a quote, a `%`, a `\` or a control character after the render.
    NotAnArgument(String),
    /// An argument could not be rendered.
    Render(RenderError),
    /// An address family is not one of the families the data allows (`data/service-roots.toml`, `[unit] address_families`).
    NotAFamily(String),
}

/// What a unit says about its program (the spec says the rest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitFacts {
    /// The name of the unit, without `.service`.
    pub name: String,
    /// One line of text: what the service is.
    pub description: String,
    /// The program, an absolute path.
    pub program: String,
    /// The arguments; `${service:<key>}` is replaced from the spec, a vault placeholder is refused.
    pub arguments: Vec<String>,
    /// The address families the service opens; empty = all of the data's list; a name outside that list is refused (narrow, never widen).
    pub address_families: Vec<String>,
}

fn plain_description(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 80
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.' | b','))
}

fn plain_argument(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'%' | b'\\' | b'$'))
}

/// The text of `<name>.service`.
///
/// # Errors
/// [`UnitError`] names the first value that is not plain.
pub fn unit_text(facts: &UnitFacts, spec: &ServiceSpec) -> Result<String, UnitError> {
    if !is_plain_name(&facts.name) {
        return Err(UnitError::NotAName);
    }
    if !is_plain_path(&facts.program) || !facts.program.starts_with(roots().program_root.as_str()) {
        return Err(UnitError::NotAProgram);
    }
    let allowed = &roots().address_families;
    for family in &facts.address_families {
        if !allowed.contains(family) {
            return Err(UnitError::NotAFamily(family.clone()));
        }
    }
    let families = if facts.address_families.is_empty() {
        allowed.join(" ")
    } else {
        facts.address_families.join(" ")
    };
    if !plain_description(&facts.description) {
        return Err(UnitError::NotADescription);
    }
    let mut start = facts.program.clone();
    for argument in &facts.arguments {
        let value = render_plain(argument, spec).map_err(UnitError::Render)?;
        if !plain_argument(&value) {
            return Err(UnitError::NotAnArgument(value));
        }
        start.push(' ');
        start.push_str(&value);
    }
    let (user, group) = (spec.user(), spec.group());
    let (state, statics, tls, config) = (
        spec.state_dir(),
        spec.static_dir(),
        spec.tls_dir(),
        spec.config_path(),
    );
    Ok(format!(
        "[Unit]\nDescription={}\nAfter=network-online.target\nWants=network-online.target\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n\
[Service]\nType=simple\nUser={user}\nGroup={group}\nExecStart={start}\nRestart=on-failure\nRestartSec=5s\nUMask=0077\nLimitNOFILE=65536\n\
RuntimeDirectory={user}\nRuntimeDirectoryMode=0750\n\
NoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\nPrivateDevices=true\nProtectKernelTunables=true\n\
ProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nRestrictRealtime=true\nLockPersonality=true\n\
RestrictAddressFamilies={families}\nCapabilityBoundingSet=\nAmbientCapabilities=\n\
ReadWritePaths={state}\nReadOnlyPaths={statics} {tls} {config}\n\n[Install]\nWantedBy=multi-user.target\n",
        facts.description
    ))
}

/// The text of `<name>.conf` for `sysusers.d`: the user (and its group of the same name) with the state folder as home and no login shell.
///
/// # Errors
/// [`UnitError::NotADescription`] for a bad description.
pub fn sysusers_text(description: &str, spec: &ServiceSpec) -> Result<String, UnitError> {
    if !plain_description(description) {
        return Err(UnitError::NotADescription);
    }
    // The spec derives ONE name for the user and the group, so `u` makes both (a user has a group of the same name).
    let (user, home) = (spec.user(), spec.state_dir());
    Ok(format!(
        "u {user} - \"{description}\" {home} /usr/sbin/nologin\n"
    ))
}
