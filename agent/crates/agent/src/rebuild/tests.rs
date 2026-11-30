use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    sync::Arc,
    time::Duration,
};

use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth, fs_root::JOURNAL_DIR};

use super::*;

const VHOST: &str = "/etc/nginx/lpanel/sites/example.com.conf";
const SAVED_VHOST: &str = "/etc/nginx/lpanel/sites/example.com.off";
const POOL: &str = "/etc/php/8.3/fpm/pool.d/lp-alice.conf";
const SAVED_POOL: &str = "/etc/php/8.3/fpm/pool.d/lp-alice.off";

struct Fixture {
    root: tempfile::TempDir,
    fs: FsRoot,
}

impl Fixture {
    fn new(suspended: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let fixture = Self { root, fs };
        fixture.write(
            "/etc/passwd",
            b"alice:x:23001:23001:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
        );
        fixture.write("/etc/group", b"alice:x:23001:\n");
        let expiry = if suspended { "1" } else { "" };
        fixture.write(
            "/etc/shadow",
            format!("alice:!:20000:0:99999:7::{expiry}:\n"),
        );
        let record = "/var/lib/lpanel-agent/accounts/alice.json";
        fixture.write(
            record,
            json!({"disk_mb": null, "state": {
                "phase": "ready", "owner": {"uid": 23001, "gid": 23001},
                "suspended": suspended, "quota_enforced": false,
            }})
            .to_string(),
        );
        for path in ["/etc/shadow", record] {
            fs::set_permissions(fixture.path(path), fs::Permissions::from_mode(0o600)).unwrap();
        }
        for dir in [
            SITES_DIR,
            "/etc/php/8.3/fpm/pool.d",
            "/etc/php/8.4/fpm/pool.d",
        ] {
            fs::create_dir_all(fixture.path(dir)).unwrap();
        }
        fixture.write("/etc/nginx/fastcgi.conf", b"# Stock FastCGI parameters\n");
        fixture
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, contents: impl AsRef<[u8]>) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn plan(&self, input: Value) -> Result<Value, ResponseError> {
        let input = validate::rebuild_params(input.as_object().unwrap())?;
        plan(&self.fs, &input, deadline(), system_domains)
    }

    fn seed_current_configs(&self, suspended: bool) {
        let templates = SiteTemplates::with_system_domains(
            &self.fs,
            "alice",
            "example.com",
            &["www.example.com".into()],
            "8.3",
            system_domains,
        )
        .unwrap();
        self.write(VHOST, templates.render_vhost(suspended).unwrap().contents);
        if suspended {
            self.write(SAVED_VHOST, templates.render_vhost(false).unwrap().contents);
        }
        self.write(
            if suspended { SAVED_POOL } else { POOL },
            templates.render_pool().unwrap().contents,
        );
    }
}

fn system_domains(key: &str) -> Result<String, env::VarError> {
    match key {
        "LPANEL_ADMIN_DOMAIN" => Ok("admin.example.net".into()),
        "LPANEL_PANEL_DOMAIN" => Ok("panel.example.net".into()),
        "LPANEL_MAIL_HOST" => Ok("mail.example.net".into()),
        "LPANEL_LANDING_DOMAIN" => Ok("example.net".into()),
        _ => Err(env::VarError::NotPresent),
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn desired(suspended: bool) -> Value {
    json!({"dry_run": true,
        "accounts": [{"user": "alice", "suspended": suspended}],
        "sites": [{"user": "alice", "domain": "EXAMPLE.COM", "aliases": ["WWW.EXAMPLE.COM"], "php": "8.3"}],
    })
}

#[test]
fn matching_active_and_suspended_configs_are_no_ops() {
    for suspended in [false, true] {
        let fixture = Fixture::new(suspended);
        fixture.seed_current_configs(suspended);
        assert_eq!(
            fixture.plan(desired(suspended)).unwrap(),
            json!({
                "create": [], "change": [], "delete": [], "unmanaged": [],
            })
        );
    }
}

#[test]
fn changed_template_and_missing_files_are_planned_without_writes() {
    let fixture = Fixture::new(true);
    fixture.seed_current_configs(true);
    let vhost = fs::read_to_string(fixture.path(VHOST)).unwrap();
    let old = vhost.replace("This site is suspended.", "This account is suspended.");
    assert_ne!(old, vhost);
    fixture.write(VHOST, &old);
    fs::remove_file(fixture.path(SAVED_VHOST)).unwrap();
    fs::remove_file(fixture.path(SAVED_POOL)).unwrap();

    assert_eq!(
        fixture.plan(desired(true)).unwrap(),
        json!({
            "create": [SAVED_VHOST, SAVED_POOL], "change": [VHOST], "delete": [], "unmanaged": [],
        })
    );
    assert_eq!(fs::read_to_string(fixture.path(VHOST)).unwrap(), old);
    assert!(!fixture.path(SAVED_VHOST).exists());
    assert!(!fixture.path(SAVED_POOL).exists());
}

#[tokio::test]
async fn rpc_plans_only_marker_owned_hosted_deletions() {
    let fixture = Fixture::new(false);
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let stale_pool = "/etc/php/8.2/fpm/pool.d/lp-olduser.conf";
    let custom = "/etc/nginx/lpanel/sites/custom.example.com.conf";
    let link = "/etc/nginx/lpanel/sites/link.example.com.conf";
    let custom_pool = "/etc/php/8.3/fpm/pool.d/lp-custom.conf";
    let probe = "/etc/php/8.3/fpm/pool.d/lpanel-probe.conf";
    let system_vhost = "/etc/nginx/conf.d/lpanel-admin.conf";
    let files: [(&str, &[u8]); 6] = [
        (stale, MANAGED_MARKER),
        (stale_pool, POOL_MARKER),
        (custom, b"# local vhost with a non-UTF-8 comment: \xff\n"),
        (custom_pool, b"[lp-custom]\n"),
        (probe, POOL_MARKER),
        (system_vhost, MANAGED_MARKER),
    ];
    for (path, contents) in files {
        fixture.write(path, contents);
    }
    symlink("custom.example.com.conf", fixture.path(link)).unwrap();
    let runner = Arc::new(FakeRunner::new([]));
    let ops = Operations {
        fs: fixture.fs.clone(),
        runner: runner.clone(),
        recovery: RecoveryHealth::default(),
    };
    let response = crate::dispatch_with_context(
        br#"{"id":"rebuild","op":"system.rebuild","params":{"dry_run":true,"accounts":[],"sites":[]}}"#,
        deadline(), &ops,
    ).await;
    assert!(response.ok, "{:?}", response.error);
    assert_eq!(
        response.result.unwrap(),
        json!({
            "create": [], "change": [], "delete": [stale, stale_pool], "unmanaged": [custom, link, custom_pool],
        })
    );
    for (path, contents) in files {
        assert_eq!(fs::read(fixture.path(path)).unwrap(), contents);
    }
    assert!(
        fs::symlink_metadata(fixture.path(link))
            .unwrap()
            .is_symlink()
    );
    assert!(!fixture.path(JOURNAL_DIR).exists());
    assert!(runner.calls().is_empty());
}

#[test]
fn rejects_retained_nginx_links_to_planned_deletions() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let retained = "/etc/nginx/lpanel/sites/retained.example.com.conf";
    for target in [
        "stale.example.com.off",
        "/etc/nginx/lpanel/sites/stale.example.com.off",
        "intermediate.off",
    ] {
        let fixture = Fixture::new(false);
        fixture.write(stale, MANAGED_MARKER);
        symlink(
            "stale.example.com.off",
            fixture.path("/etc/nginx/lpanel/sites/intermediate.off"),
        )
        .unwrap();
        symlink(target, fixture.path(retained)).unwrap();

        let input = json!({"dry_run": true, "accounts": [], "sites": []});
        let error = fixture.plan(input).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains(retained));
        assert!(error.message.contains(stale));
        assert_eq!(fs::read(fixture.path(stale)).unwrap(), MANAGED_MARKER);
        assert_eq!(
            fs::read_link(fixture.path(retained)).unwrap(),
            Path::new(target)
        );
    }
}

#[test]
fn rejects_explicit_includes_from_retained_nginx_vhosts() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let retained = "/etc/nginx/lpanel/sites/retained.example.com.conf";
    for contents in [
        format!("include {stale};\n"),
        "'include' # comment\n  \"lpanel/sites/stale.example.com.off\" ;\n".to_owned(),
    ] {
        let fixture = Fixture::new(false);
        fixture.write(stale, MANAGED_MARKER);
        fixture.write(retained, &contents);

        let input = json!({"dry_run": true, "accounts": [], "sites": []});
        let error = fixture.plan(input).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains(retained));
        assert!(error.message.contains(stale));
        assert_eq!(fs::read(fixture.path(stale)).unwrap(), MANAGED_MARKER);
        assert_eq!(
            fs::read_to_string(fixture.path(retained)).unwrap(),
            contents
        );
    }
}

#[test]
fn rejects_transitive_includes_from_the_main_nginx_config() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let snippet = "/etc/nginx/snippets/custom.inc";
    let fixture = Fixture::new(false);
    fixture.write(stale, MANAGED_MARKER);
    fixture.write("/etc/nginx/nginx.conf", "http { include conf.d/*.conf; }\n");
    fixture.write(
        "/etc/nginx/conf.d/local.conf",
        "include snippets/custom.inc;\n",
    );
    fixture.write(snippet, format!("include {stale};\n"));

    let input = json!({"dry_run": true, "accounts": [], "sites": []});
    let error = fixture.plan(input).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(snippet));
    assert!(error.message.contains(stale));
}

#[test]
fn rejects_included_symlinks_matched_by_a_glob() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let retained = "/etc/nginx/lpanel/sites/retained.example.com.conf";
    let fixture = Fixture::new(false);
    fixture.write(stale, MANAGED_MARKER);
    fixture.write(retained, "include snippets/*.[i]nc;\n");
    fs::create_dir(fixture.path("/etc/nginx/snippets")).unwrap();
    symlink(stale, fixture.path("/etc/nginx/snippets/stale.inc")).unwrap();

    let input = json!({"dry_run": true, "accounts": [], "sites": []});
    let error = fixture.plan(input).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(retained));
    assert!(error.message.contains(stale));
}

#[test]
fn rejects_globs_the_planner_cannot_verify() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let retained = "/etc/nginx/lpanel/sites/retained.example.com.conf";
    let fixture = Fixture::new(false);
    fixture.write(stale, MANAGED_MARKER);
    fixture.write(retained, "include lpanel/*/*.off;\n");

    let input = json!({"dry_run": true, "accounts": [], "sites": []});
    let error = fixture.plan(input).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(retained));
    assert!(error.message.contains("nonliteral directory"));
}

#[test]
fn permits_deleting_direct_glob_matches() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.conf";
    let retained = "/etc/nginx/lpanel/sites/retained.example.com.conf";
    let fixture = Fixture::new(false);
    fixture.write(stale, MANAGED_MARKER);
    fixture.write(
        "/etc/nginx/nginx.conf",
        "http { include lpanel/sites/*.conf; }\n",
    );
    fixture.write(
        retained,
        format!("# include {stale};\nserver {{ return 200 \"include {stale};\"; include fastcgi.conf; }}\n"),
    );

    let input = json!({"dry_run": true, "accounts": [], "sites": []});
    assert_eq!(
        fixture.plan(input).unwrap(),
        json!({"create": [], "change": [], "delete": [stale], "unmanaged": [retained]})
    );
}

#[test]
fn verifies_includes_against_the_rendered_replacement() {
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    let fixture = Fixture::new(false);
    fixture.seed_current_configs(false);
    fixture.write(stale, MANAGED_MARKER);
    let old = [
        &fs::read(fixture.path(VHOST)).unwrap()[..],
        format!("include {stale};\n").as_bytes(),
    ]
    .concat();
    fixture.write(VHOST, &old);
    fixture.write(
        "/etc/nginx/nginx.conf",
        "http { include lpanel/sites/*.conf; }\n",
    );

    assert_eq!(
        fixture.plan(desired(false)).unwrap(),
        json!({"create": [], "change": [VHOST], "delete": [stale], "unmanaged": []})
    );
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), old);
}

#[test]
fn rejects_unresolvable_nginx_links_when_planning_deletions() {
    let fixture = Fixture::new(false);
    fixture.write(
        "/etc/nginx/lpanel/sites/stale.example.com.off",
        MANAGED_MARKER,
    );
    let retained = "/etc/nginx/lpanel/sites/retained.example.com.conf";
    symlink("missing.off", fixture.path(retained)).unwrap();

    let input = json!({"dry_run": true, "accounts": [], "sites": []});
    let error = fixture.plan(input).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(retained));
}

#[test]
fn rejects_unmanaged_live_account_pools_across_versions() {
    let other_pool = "/etc/php/8.4/fpm/pool.d/lp-alice.conf";
    for (suspended, path) in [(false, other_pool), (true, other_pool), (true, POOL)] {
        let fixture = Fixture::new(suspended);
        let unmanaged = b"[lp-alice]\nlisten = /run/php/lp-alice.sock\n";
        fixture.write(path, unmanaged);
        let error = fixture.plan(desired(suspended)).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains(path));
        assert_eq!(fs::read(fixture.path(path)).unwrap(), unmanaged);
    }
}

#[test]
fn plans_to_remove_managed_live_account_pool_from_another_version() {
    let fixture = Fixture::new(false);
    let other_pool = "/etc/php/8.4/fpm/pool.d/lp-alice.conf";
    let saved_pool = "/etc/php/8.4/fpm/pool.d/lp-alice.off";
    fixture.write(other_pool, POOL_MARKER);
    fixture.write(saved_pool, b"[lp-alice]\nlisten = /run/php/lp-alice.sock\n");

    assert_eq!(
        fixture.plan(desired(false)).unwrap(),
        json!({
            "create": [VHOST, POOL], "change": [], "delete": [other_pool], "unmanaged": [saved_pool],
        })
    );
}

#[test]
fn updates_legacy_vhosts_at_expected_paths_for_their_account() {
    for (suspended, path) in [(false, VHOST), (true, SAVED_VHOST)] {
        let fixture = Fixture::new(suspended);
        fixture.seed_current_configs(suspended);
        let current = fs::read(fixture.path(path)).unwrap();
        let legacy = current.strip_prefix(MANAGED_MARKER).unwrap();
        let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
        fixture.write(path, legacy);
        fixture.write(stale, b"# lpanel-account: alice\n");

        assert_eq!(
            fixture.plan(desired(suspended)).unwrap(),
            json!({"create": [], "change": [path], "delete": [], "unmanaged": [stale]})
        );
        assert_eq!(fs::read(fixture.path(path)).unwrap(), legacy);
    }
}

#[test]
fn rejects_legacy_vhosts_at_expected_paths_with_a_mismatched_owner() {
    let fixture = Fixture::new(false);
    for header in [
        "# lpanel-account: alice2\n",
        "# custom vhost\n# lpanel-account: alice\n",
    ] {
        fixture.write(VHOST, header);
        let error = fixture.plan(desired(false)).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains(VHOST));
    }
}

#[test]
fn sites_share_the_account_pool() {
    let fixture = Fixture::new(false);
    let mut input = desired(false);
    let other = "/etc/nginx/lpanel/sites/other.example.com.conf";
    input["sites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"user":"alice","domain":"other.example.com","php":"8.3"}));
    assert_eq!(
        fixture.plan(input).unwrap(),
        json!({
            "create": [VHOST, other, POOL], "change": [], "delete": [], "unmanaged": [],
        })
    );
}

#[test]
fn rejects_invalid_or_inconsistent_desired_state() {
    let fixture = Fixture::new(false);
    for (field, value) in [
        ("domain", json!("admin.example.net")),
        ("aliases", json!(["foo.example.com; return 200"])),
        ("aliases", json!(["example.com"])),
        ("user", json!("unknown")),
        ("php", json!("9.9")),
        ("path", json!("/etc/nginx/conf.d/lpanel-admin.conf")),
    ] {
        let mut input = desired(false);
        input["sites"][0][field] = value;
        assert!(
            matches!(fixture.plan(input).unwrap_err().code, ErrorCode::Validation),
            "{field}"
        );
    }
    for other in [
        json!({"user":"alice","domain":"example.com","php":"8.3"}),
        json!({"user":"alice","domain":"another.example.com","aliases":["www.example.com"],"php":"8.3"}),
        json!({"user":"alice","domain":"another.example.com","php":"8.4"}),
    ] {
        let mut input = desired(false);
        input["sites"].as_array_mut().unwrap().push(other);
        assert!(matches!(
            fixture.plan(input).unwrap_err().code,
            ErrorCode::Validation
        ));
    }
    let mut input = desired(false);
    let account = input["accounts"][0].clone();
    input["accounts"].as_array_mut().unwrap().push(account);
    assert!(matches!(
        fixture.plan(input).unwrap_err().code,
        ErrorCode::Validation
    ));
    assert!(matches!(
        fixture.plan(desired(true)).unwrap_err().code,
        ErrorCode::Conflict
    ));
}

#[test]
fn reports_unmanaged_destination_and_wildcard_conflicts() {
    let fixture = Fixture::new(false);
    fixture.write(VHOST, b"# custom vhost\n");
    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(VHOST));
    fs::remove_file(fixture.path(VHOST)).unwrap();

    let wildcard = "/etc/nginx/lpanel/sites/wildcard.conf";
    fixture.write(wildcard, b"server { server_name *.example.com; }\n");
    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(wildcard));
}

#[tokio::test]
async fn requires_explicit_dry_run_and_leaves_pending_recovery_alone() {
    let fixture = Fixture::new(false);
    let runner = Arc::new(FakeRunner::new([]));
    let ops = Operations {
        fs: fixture.fs.clone(),
        runner: runner.clone(),
        recovery: RecoveryHealth::default(),
    };
    let mut input = json!({"accounts":[], "sites":[]});
    let error = dispatch(&ops, input.as_object().unwrap(), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));
    input["dry_run"] = json!(false);
    let error = dispatch(&ops, input.as_object().unwrap(), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));

    fixture
        .fs
        .private_directory(Path::new(JOURNAL_DIR))
        .unwrap();
    let journal = format!("{JOURNAL_DIR}/pending.json");
    fixture.write(&journal, b"pending recovery\n");
    input["dry_run"] = json!(true);
    let error = dispatch(&ops, input.as_object().unwrap(), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert_eq!(
        fs::read(fixture.path(&journal)).unwrap(),
        b"pending recovery\n"
    );
    assert!(runner.calls().is_empty());
}
