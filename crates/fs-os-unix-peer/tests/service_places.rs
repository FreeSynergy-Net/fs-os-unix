//! The places and the names of a service are DERIVED from the package, a service.toml only asserts them; `root`, another service, `/etc`
//! and the other folders of the system are refused, and a config with vault references is not made world readable.
//!
//! Pattern: Table of rows - the refusals are driven by the data tables of the crate (`data/service-roots.toml`, `data/refused-service-names.toml`).

use fs_os_unix_peer::{RenderError, ServiceSpec, ServiceSpecError, render_config};

const SERVICE: &str = r#"
[service]
user = "fs-kanidm"
group = "fs-kanidm"
config_path = "/etc/fs-kanidm/server.toml"
tls_dir = "/etc/fs-kanidm/tls"
state_dir = "/var/lib/fs-kanidm"
static_dir = "/usr/share/fs-kanidm"
"#;

fn parse(text: &str) -> Result<ServiceSpec, ServiceSpecError> {
    ServiceSpec::parse(text, "kanidm")
}

#[test]
fn a_name_that_is_the_account_of_the_system_is_refused() {
    for name in ["root", "wheel", "adm", "shadow", "disk"] {
        let text = SERVICE.replace("user = \"fs-kanidm\"", &format!("user = \"{name}\""));
        assert_eq!(
            parse(&text).err(),
            Some(ServiceSpecError::RefusedName(name.to_owned())),
            "{name}"
        );
    }
    let group = SERVICE.replace("group = \"fs-kanidm\"", "group = \"shadow\"");
    assert_eq!(
        parse(&group).err(),
        Some(ServiceSpecError::RefusedName("shadow".to_owned()))
    );
}

#[test]
fn a_name_that_is_not_the_one_derived_from_the_package_is_refused() {
    let other = SERVICE.replace("user = \"fs-kanidm\"", "user = \"fs-other\"");
    assert_eq!(
        parse(&other).err(),
        Some(ServiceSpecError::NameNotDerived("user"))
    );
    let group = SERVICE.replace("group = \"fs-kanidm\"", "group = \"kanidmd\"");
    assert_eq!(
        parse(&group).err(),
        Some(ServiceSpecError::NameNotDerived("group"))
    );
    assert_eq!(
        ServiceSpec::parse(SERVICE, "").err(),
        Some(ServiceSpecError::NotAModule)
    );
    assert_eq!(
        ServiceSpec::parse(SERVICE, "Kan idm").err(),
        Some(ServiceSpecError::NotAModule)
    );
}

#[test]
fn a_path_that_is_not_the_place_derived_from_the_package_is_refused() {
    for (from, to, key) in [
        ("/var/lib/fs-kanidm", "/etc", "state_dir"),
        ("/var/lib/fs-kanidm", "/usr", "state_dir"),
        ("/var/lib/fs-kanidm", "/var/lib/fs-other", "state_dir"),
        ("/var/lib/fs-kanidm", "/srv/freesynergy/kanidm", "state_dir"),
        ("/etc/fs-kanidm/tls", "/etc/ssl", "tls_dir"),
        ("/usr/share/fs-kanidm", "/usr/share", "static_dir"),
        ("/etc/fs-kanidm/server.toml", "/etc/passwd", "config_path"),
        (
            "/etc/fs-kanidm/server.toml",
            "/etc/fs-kanidm/tls/x.toml",
            "config_path",
        ),
    ] {
        let text = SERVICE.replace(from, to);
        assert_eq!(
            parse(&text).err(),
            Some(ServiceSpecError::PathNotPlaced(key)),
            "{from} -> {to}"
        );
    }
    let root = SERVICE.replace("/var/lib/fs-kanidm", "/");
    assert_eq!(
        parse(&root).err(),
        Some(ServiceSpecError::NotAPath("state_dir"))
    );
}

#[test]
fn a_config_that_names_the_vault_is_listed_so_that_it_is_written_0640() {
    let spec = parse(SERVICE).expect("a spec");
    let secret = render_config("key = \"${vault:fs/kanidm/key}\"\n", &spec).expect("a config");
    assert_eq!(secret.vault_refs, ["fs/kanidm/key"]);
    let plain = render_config("db = \"${service:state_dir}/x.db\"\n", &spec).expect("a config");
    assert_eq!(plain.vault_refs, [] as [String; 0]);
    assert_eq!(
        render_config("a = \"${vault:}\"", &spec).err(),
        Some(RenderError::BadVaultRef(String::new()))
    );
}
