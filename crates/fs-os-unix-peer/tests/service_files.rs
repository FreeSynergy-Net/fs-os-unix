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
user = "kanidmd"
group = "kanidmd"
config_path = "/etc/kanidmd/server.toml"
tls_dir = "/etc/kanidmd/tls"
state_dir = "/srv/freesynergy/kanidm"
static_dir = "/usr/share/kanidmd/static"
"#;

const TEMPLATE: &str = "domain = \"${vault:fs/kanidm/domain}\"\ndb_path = \"${service:state_dir}/kanidm.db\"\n\
tls_chain = \"${service:tls_dir}/chain.pem\"\ntls_key = \"${vault:fs/kanidm/tls-key#file}\"\npath = \"${service:state_dir}/backups/\"\n";

fn spec() -> ServiceSpec {
    ServiceSpec::parse(SERVICE).expect("the service of the package")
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
    }
}

#[test]
fn the_spec_of_the_package_is_read() {
    let spec = spec();
    assert_eq!((spec.user(), spec.group()), ("kanidmd", "kanidmd"));
    assert_eq!(spec.config_path(), "/etc/kanidmd/server.toml");
    assert_eq!(spec.state_dir(), "/srv/freesynergy/kanidm");
}

#[test]
fn a_spec_that_breaks_a_rule_is_refused_with_the_key() {
    let with = |from: &str, to: &str| ServiceSpec::parse(&SERVICE.replace(from, to)).err();
    assert_eq!(
        ServiceSpec::parse("= nope").err(),
        Some(ServiceSpecError::NotToml)
    );
    assert_eq!(
        ServiceSpec::parse("x = 1").err(),
        Some(ServiceSpecError::NoServiceTable)
    );
    assert_eq!(
        with("user = \"kanidmd\"\n", ""),
        Some(ServiceSpecError::Missing("user"))
    );
    assert_eq!(
        with("user = \"kanidmd\"", "user = \"Kanidm D\""),
        Some(ServiceSpecError::NotAName("user"))
    );
    assert_eq!(
        with("user = \"kanidmd\"", "user = 7"),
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
        let text = SERVICE.replace("/etc/kanidmd/server.toml", bad);
        assert_eq!(
            ServiceSpec::parse(&text).err(),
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
            .contains("db_path = \"/srv/freesynergy/kanidm/kanidm.db\"")
    );
    assert!(
        rendered
            .text
            .contains("tls_chain = \"/etc/kanidmd/tls/chain.pem\"")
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
        Ok("kanidmd")
    );
}

#[test]
fn the_unit_carries_the_spec_and_the_hardening() {
    let unit = unit_text(&facts(), &spec()).expect("a unit");
    for line in [
        "User=kanidmd",
        "Group=kanidmd",
        "ExecStart=/usr/sbin/kanidmd server -c /etc/kanidmd/server.toml",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "PrivateTmp=true",
        "ReadWritePaths=/srv/freesynergy/kanidm",
        "ReadOnlyPaths=/usr/share/kanidmd/static /etc/kanidmd/tls /etc/kanidmd/server.toml",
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
fn the_sysusers_file_makes_the_user_and_the_group() {
    let same = sysusers_text("Kanidm service", &spec()).expect("a file");
    assert_eq!(
        same,
        "u kanidmd - \"Kanidm service\" /srv/freesynergy/kanidm /usr/sbin/nologin\n"
    );
    let other = ServiceSpec::parse(&SERVICE.replace("group = \"kanidmd\"", "group = \"idm\""))
        .expect("another group");
    let text = sysusers_text("Kanidm service", &other).expect("a file");
    assert_eq!(text.lines().next(), Some("g idm -"));
    assert!(text.lines().any(|l| l == "m kanidmd idm"));
    assert_eq!(
        sysusers_text("a \"b\"", &spec()),
        Err(UnitError::NotADescription)
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_writer_refuses_what_is_not_a_clean_file_below_etc() {
    use fs_os_unix_peer::{WriteError, write_service_file};
    let refused = |path: &str, text: &str| write_service_file(path, text).err();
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
