//! The service files made from a spec: the spec is read and refused by its rules, the template renders without a secret, the unit
//! and the sysusers file carry exactly the values of the spec, and the writer refuses what is not a clean file below `/etc`.
//!
//! Pattern: Table of rows - the real `service.toml` and the config template of the Kanidm service stand in as data.

use fs_os_unix_peer::{
    RenderError, ServiceSpec, ServiceSpecError, UnitError, UnitFacts, render_config, render_plain,
    sysusers_text, unit_text,
};

const SERVICE: &str = r#"
[service]
user = "fs-kanidm"
group = "fs-kanidm"
config_path = "/etc/fs-kanidm/server.toml"
tls_dir = "/etc/fs-kanidm/tls"
state_dir = "/var/lib/fs-kanidm"
static_dir = "/usr/share/fs-kanidm"
"#;

const TEMPLATE: &str = "domain = \"${vault:fs/kanidm/domain}\"\ndb_path = \"${service:state_dir}/kanidm.db\"\n\
tls_chain = \"${service:tls_dir}/chain.pem\"\ntls_key = \"${vault:fs/kanidm/tls-key#file}\"\npath = \"${service:state_dir}/backups/\"\n";

fn spec() -> ServiceSpec {
    ServiceSpec::parse(SERVICE, "kanidm").expect("the service of the package")
}

fn facts() -> UnitFacts {
    UnitFacts {
        name: "kanidmd".to_owned(),
        description: "Kanidm identity server".to_owned(),
        program: "/usr/sbin/kanidmd".to_owned(),
        arguments: vec![
            "server".to_owned(),
            "-c".to_owned(),
            "${service:config_path}".to_owned(),
        ],
        address_families: Vec::new(),
    }
}

#[test]
fn the_spec_of_the_package_is_read() {
    let spec = spec();
    assert_eq!((spec.user(), spec.group()), ("fs-kanidm", "fs-kanidm"));
    assert_eq!(spec.config_path(), "/etc/fs-kanidm/server.toml");
    assert_eq!(spec.state_dir(), "/var/lib/fs-kanidm");
}

#[test]
fn a_spec_that_breaks_a_rule_is_refused_with_the_key() {
    let with =
        |from: &str, to: &str| ServiceSpec::parse(&SERVICE.replace(from, to), "kanidm").err();
    assert_eq!(
        ServiceSpec::parse("= nope", "kanidm").err(),
        Some(ServiceSpecError::NotToml)
    );
    assert_eq!(
        ServiceSpec::parse("x = 1", "kanidm").err(),
        Some(ServiceSpecError::NoServiceTable)
    );
    assert_eq!(
        with("user = \"fs-kanidm\"\n", ""),
        Some(ServiceSpecError::Missing("user"))
    );
    assert_eq!(
        with("user = \"fs-kanidm\"", "user = \"Kanidm D\""),
        Some(ServiceSpecError::NotAName("user"))
    );
    assert_eq!(
        with("user = \"fs-kanidm\"", "user = 7"),
        Some(ServiceSpecError::WrongKey("user".to_owned()))
    );
    assert_eq!(
        with("[service]", "[service]\nshell = \"x\""),
        Some(ServiceSpecError::WrongKey("shell".to_owned()))
    );
    for bad in [
        "etc/x",
        "/etc/../x",
        "/etc//x",
        "/etc/x/",
        "/",
        "/etc/a b",
        "/etc/a\"b",
        "/etc/$x",
    ] {
        let text = SERVICE.replace("/etc/fs-kanidm/server.toml", &bad.replace('"', "\\\""));
        assert_eq!(
            ServiceSpec::parse(&text, "kanidm").err(),
            Some(ServiceSpecError::NotAPath("config_path")),
            "{bad}"
        );
    }
}

#[test]
fn the_template_is_rendered_and_the_vault_placeholders_stay() {
    let rendered = render_config(TEMPLATE, &spec()).expect("a template");
    assert!(
        rendered
            .text
            .contains("db_path = \"/var/lib/fs-kanidm/kanidm.db\"")
    );
    assert!(
        rendered
            .text
            .contains("tls_chain = \"/etc/fs-kanidm/tls/chain.pem\"")
    );
    assert!(rendered.text.contains("${vault:fs/kanidm/tls-key#file}"));
    assert!(!rendered.text.contains("${service:"));
    assert_eq!(
        rendered.vault_refs,
        ["fs/kanidm/domain", "fs/kanidm/tls-key#file"]
    );
}

#[test]
fn a_template_that_breaks_a_rule_is_refused() {
    let render = |text: &str| render_config(text, &spec()).err();
    assert_eq!(
        render("a = \"${service:nope}\""),
        Some(RenderError::UnknownKey("nope".to_owned()))
    );
    assert_eq!(
        render("a = \"${env:HOME}\""),
        Some(RenderError::UnknownKind("env".to_owned()))
    );
    assert_eq!(
        render("a = \"${service:user\""),
        Some(RenderError::Unclosed)
    );
    assert_eq!(
        render("a = \"${service:user\n}\""),
        Some(RenderError::Unclosed)
    );
    assert_eq!(
        render("a = \"${vault:}\""),
        Some(RenderError::BadVaultRef(String::new()))
    );
    assert_eq!(
        render("a = \"${vault:a b}\""),
        Some(RenderError::BadVaultRef("a b".to_owned()))
    );
}

#[test]
fn a_text_that_may_not_name_the_vault_refuses_it() {
    assert_eq!(
        render_plain("${vault:x}", &spec()),
        Err(RenderError::VaultNotAllowed("x".to_owned()))
    );
    assert_eq!(
        render_plain("${service:group}", &spec()).as_deref(),
        Ok("fs-kanidm")
    );
}

#[test]
fn the_unit_carries_the_spec_and_the_hardening() {
    let unit = unit_text(&facts(), &spec()).expect("a unit");
    for line in [
        "User=fs-kanidm",
        "Group=fs-kanidm",
        "ExecStart=/usr/sbin/kanidmd server -c /etc/fs-kanidm/server.toml",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "PrivateTmp=true",
        // the runtime folder below /run (the admin socket lives there), made by systemd for the service user
        "RuntimeDirectory=fs-kanidm",
        "RuntimeDirectoryMode=0750",
        "ReadWritePaths=/var/lib/fs-kanidm",
        "ReadOnlyPaths=/usr/share/fs-kanidm /etc/fs-kanidm/tls /etc/fs-kanidm/server.toml",
        "Restart=on-failure",
        "WantedBy=multi-user.target",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line}");
    }
    assert!(!unit.contains("${") && !unit.contains("vault"));
}

#[test]
fn a_unit_with_a_value_that_is_not_plain_is_refused() {
    let spec = spec();
    let with = |change: &dyn Fn(&mut UnitFacts)| {
        let mut facts = facts();
        change(&mut facts);
        unit_text(&facts, &spec).err()
    };
    assert_eq!(
        with(&|f| f.name = "Kanidm".to_owned()),
        Some(UnitError::NotAName)
    );
    assert_eq!(
        with(&|f| f.program = "kanidmd".to_owned()),
        Some(UnitError::NotAProgram)
    );
    assert_eq!(
        with(&|f| f.program = "/tmp/kanidmd".to_owned()),
        Some(UnitError::NotAProgram),
        "the program lies below /usr"
    );
    assert_eq!(
        with(&|f| f.address_families = vec!["AF_PACKET".to_owned()]),
        Some(UnitError::NotAFamily("AF_PACKET".to_owned()))
    );
    assert_eq!(
        with(&|f| f.description = "a\nExecStartPre=/bin/sh".to_owned()),
        Some(UnitError::NotADescription)
    );
    assert_eq!(
        with(&|f| f.arguments.push("a b".to_owned())),
        Some(UnitError::NotAnArgument("a b".to_owned()))
    );
    assert_eq!(
        with(&|f| f.arguments.push("${vault:x}".to_owned())),
        Some(UnitError::Render(RenderError::VaultNotAllowed(
            "x".to_owned()
        )))
    );
}

#[test]
fn the_sysusers_file_makes_the_user_and_its_group() {
    let same = sysusers_text("Kanidm service", &spec()).expect("a file");
    assert_eq!(
        same,
        "u fs-kanidm - \"Kanidm service\" /var/lib/fs-kanidm /usr/sbin/nologin\n"
    );
    assert_eq!(
        sysusers_text("a \"b\"", &spec()),
        Err(UnitError::NotADescription)
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_writer_refuses_what_is_not_a_clean_file_below_etc() {
    use fs_os_unix_peer::{FileMode, WriteError, write_service_file};
    let refused = |path: &str, text: &str| write_service_file(path, text, &FileMode::Public).err();
    assert_eq!(refused("etc/x.conf", "a"), Some(WriteError::NotAPath));
    assert_eq!(refused("/usr/lib/x.conf", "a"), Some(WriteError::NotAPath));
    assert_eq!(
        refused("/etc/../usr/x.conf", "a"),
        Some(WriteError::NotAPath)
    );
    assert_eq!(
        refused("/etc/sysusers.d/.hidden", "a"),
        Some(WriteError::NotAPath)
    );
    assert_eq!(refused("/etc/x.conf", ""), Some(WriteError::NotAText));
    assert_eq!(refused("/etc/x.conf", "a\0b"), Some(WriteError::NotAText));
    let missing = refused("/etc/fs-no-such-folder-8391/x.conf", "a");
    assert!(
        matches!(missing, Some(WriteError::Folder(_) | WriteError::Anchor(_))),
        "{missing:?}"
    );
}

/// The group of a secret file is the group the spec derived: a spec with a system group (wheel, adm) is refused when it is read, and
/// the writer takes no name and no number from its caller (a raw number cannot be given: the `compile_fail` row of `ServiceGroup`).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_group_of_a_secret_file_is_the_group_of_the_spec() {
    use fs_os_unix_peer::ServiceGroup;
    let with =
        |from: &str, to: &str| ServiceSpec::parse(&SERVICE.replace(from, to), "kanidm").err();
    for group in ["wheel", "adm", "root", "shadow"] {
        assert!(
            with("group = \"fs-kanidm\"", &format!("group = \"{group}\"")).is_some(),
            "{group}"
        );
    }
    assert_eq!(ServiceGroup::of(&spec()).name(), "fs-kanidm");
}

/// `write_config` writes only to the config path of its spec; a different path is refused before any folder is looked at, so the row
/// needs no root.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn write_config_writes_only_where_the_spec_says() {
    use fs_os_unix_peer::{WriteError, write_config};
    let rendered = render_config(TEMPLATE, &spec()).expect("a template");
    assert_eq!(
        write_config("/etc/other/server.toml", &rendered, &spec()),
        Err(WriteError::NotAPath)
    );
}
