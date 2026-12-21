use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    sync::Arc,
    time::Duration,
};

use lpanel_proto::Response;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth, fs_root::JOURNAL_DIR};

use super::*;

mod apply;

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
        let (_, RebuildInput::Inline(input)) =
            validate::rebuild_input_params(input.as_object().unwrap())?
        else {
            unreachable!()
        };
        Ok(plan(&self.fs, &input, deadline(), system_domains)?.response())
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

#[test]
fn rebuild_stages_a_missing_instance_for_a_retained_pool() {
    let fixture = Fixture::new(false);
    let php = &crate::site::account_php::pool_path("alice", "8.3");
    let contents = crate::templates::render_php_pool("alice", "8.3")
        .unwrap()
        .contents;
    fixture.write(
        php.to_str().unwrap(),
        crate::site::account_php::config(&contents).unwrap(),
    );
    let plan = Plan {
        dedicated_live: BTreeMap::from([("alice".to_owned(), "8.3".to_owned())]),
        ..Plan::default()
    };
    fs::create_dir_all(fixture.path("/etc/systemd/system")).unwrap();
    assert!(plan.prepare(&fixture.fs, deadline()).unwrap().is_some());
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
fn preview_updates_the_installed_managed_phpmyadmin_pool() {
    let fixture = Fixture::new(false);
    fixture.seed_current_configs(false);
    fixture.write("/usr/sbin/php-fpm8.3", b"fake binary");
    let pool = "/etc/php/8.3/fpm/pool.d/lpanel-pma.conf";
    fixture.write(
        pool,
        crate::phpmyadmin::POOL.replace("pm.max_children = 16", "pm.max_children = 4"),
    );
    let tool = fixture.path("/opt/lpanel/tools/phpmyadmin");
    fs::create_dir_all(&tool).unwrap();
    symlink("5.2.3", tool.join("current")).unwrap();
    let result = fixture.plan(desired(false)).unwrap();
    assert_eq!(result["change"], json!([pool]));
    assert!(
        fs::read_to_string(fixture.path(pool))
            .unwrap()
            .contains("pm.max_children = 4")
    );
}

#[tokio::test]
async fn expired_rebuild_cannot_apply_after_waiting_for_config_lock() {
    let fixture = Fixture::new(false);
    let ops = Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::default()),
        RecoveryHealth::default(),
    );
    let lock = fixture.fs.lock_local_configuration().await;
    let monotonic_ns = || {
        let now = clock_gettime(ClockId::CLOCK_MONOTONIC).unwrap();
        now.tv_sec() as u64 * 1_000_000_000 + now.tv_nsec() as u64
    };
    let mut params = desired(false);
    params["dry_run"] = json!(false);
    params["dispatch_deadline_ns"] = json!(monotonic_ns() + 50_000_000);

    let current = params.as_object().unwrap();
    let error = dispatch_with_env(&ops, current, deadline(), system_domains)
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));
    assert_eq!(error.message, "request timed out");
    drop(lock);

    let error = dispatch_with_env(&ops, current, deadline(), system_domains)
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));
    assert_eq!(error.message, "request timed out");
    assert!(!fixture.path(VHOST).exists());
    assert!(!fixture.path(POOL).exists());

    fixture.seed_current_configs(false);
    params["dispatch_deadline_ns"] = json!(monotonic_ns() + 5_000_000_000);
    let current = params.as_object().unwrap();
    let result = dispatch_with_env(&ops, current, deadline(), system_domains)
        .await
        .unwrap();
    assert_eq!(
        result,
        json!({"create": [], "change": [], "delete": [], "unmanaged": []})
    );
}

#[test]
fn matching_active_and_suspended_configs_are_no_ops() {
    for suspended in [false, true] {
        let fixture = Fixture::new(suspended);
        fixture.seed_current_configs(suspended);
        let path = if suspended { SAVED_VHOST } else { VHOST };
        let mut config = fs::read_to_string(fixture.path(path)).unwrap();
        append_create_marker(&mut config, Some("11111111111111111111111111111111"));
        fixture.write(path, config);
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
    let ops = Operations::new(
        fixture.fs.clone(),
        runner.clone(),
        RecoveryHealth::default(),
    );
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
fn rejects_duplicate_local_entries_for_a_requested_account() {
    for path in ["/etc/passwd", "/etc/group", "/etc/shadow"] {
        let fixture = Fixture::new(false);
        let mut contents = fs::read(fixture.path(path)).unwrap();
        contents.extend_from_within(..);
        fixture.write(path, contents);
        let error = fixture.plan(desired(false)).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{path}");
        assert!(
            error
                .message
                .contains(&format!("duplicate local account entry in {path}")),
            "{error:?}"
        );
    }
}

#[test]
fn rejects_unverified_local_identities() {
    for (path, contents, message) in [
        ("/etc/passwd", "", "login is missing"),
        (
            "/etc/passwd",
            "alice:x:999:23001:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
            "local login does not match",
        ),
        (
            "/etc/passwd",
            "alice:x:23002:23001:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
            "managed account UID or GID has changed",
        ),
        ("/etc/group", "", "missing its private group"),
        (
            "/etc/group",
            "alice:x:23002:\n",
            "private group does not match",
        ),
        ("/etc/shadow", "", "missing or invalid local shadow expiry"),
        (
            "/etc/shadow",
            "alice:!:20000:0:99999:7::bad:\n",
            "missing or invalid local shadow expiry",
        ),
    ] {
        let fixture = Fixture::new(false);
        fixture.write(path, contents);
        let error = fixture.plan(desired(false)).unwrap_err();
        assert!(error.message.contains(message), "{error:?}");
    }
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

#[test]
fn ignores_unincluded_saved_vhosts_but_validates_explicit_includes() {
    let fixture = Fixture::new(false);
    let saved = "/etc/nginx/lpanel/sites/custom.off";
    fixture.write(saved, b"server_name unfinished\n");
    fixture.write(
        "/etc/nginx/nginx.conf",
        "http { include lpanel/sites/*.conf; }",
    );
    assert_eq!(
        fixture.plan(desired(false)).unwrap()["unmanaged"],
        json!([saved])
    );

    fixture.write(
        "/etc/nginx/nginx.conf",
        format!("http {{ include {saved}; }}"),
    );
    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(error.message.contains("unterminated"));

    fixture.write(saved, b"server { server_name example.com; }");
    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
}

#[test]
fn rerender_preserves_the_site_create_receipt() {
    let fixture = Fixture::new(false);
    fixture.seed_current_configs(false);
    let vhost = fixture.path(VHOST);
    let mut contents = fs::read_to_string(&vhost).unwrap();
    contents.push_str("# Force a rebuild rewrite\n");
    let request = "1234567890abcdef1234567890abcdef";
    append_create_marker(&mut contents, Some(request));
    fs::write(vhost, contents).unwrap();
    let input = desired(false);
    let (_, RebuildInput::Inline(input)) =
        validate::rebuild_input_params(input.as_object().unwrap()).unwrap()
    else {
        unreachable!()
    };
    let plan = plan(&fixture.fs, &input, deadline(), system_domains).unwrap();
    let contents = plan.change[Path::new(VHOST)].render(&fixture.fs).unwrap();
    assert!(contents.ends_with(&format!("{request}\n")));
    assert!(!contents.contains("Force a rebuild rewrite"));
}

#[test]
fn writes_no_plan_for_an_overlapping_retained_symlink() {
    let fixture = Fixture::new(false);
    let target = "/etc/nginx/snippets/custom.conf";
    let retained = "/etc/nginx/lpanel/sites/retained.conf";
    fixture.write(target, b"server { server_name \"EXAMPLE.COM\"; }\n");
    symlink(target, fixture.path(retained)).unwrap();
    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains(retained));
}

#[test]
fn refuses_unmanaged_vhosts_over_the_read_limit() {
    let fixture = Fixture::new(false);
    let path = "/etc/nginx/lpanel/sites/large.conf";
    fixture.write(path, vec![b' '; 1024 * 1024 + 1]);
    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(
        error
            .message
            .contains("configuration exceeds the read limit")
    );
}

#[tokio::test]
async fn rejects_non_boolean_dry_run_and_preview_leaves_pending_recovery_alone() {
    let fixture = Fixture::new(false);
    let runner = Arc::new(FakeRunner::new([]));
    let ops = Operations::new(
        fixture.fs.clone(),
        runner.clone(),
        RecoveryHealth::default(),
    );
    let mut input = json!({"dry_run": "true", "accounts":[], "sites":[]});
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

fn connect(ops: Arc<Operations>) -> BufReader<UnixStream> {
    let (client, server) = UnixStream::pair().unwrap();
    tokio::spawn(crate::serve_connection_with_context(server, ops));
    BufReader::new(client)
}

fn request_line(op: &str, params: &Value) -> Vec<u8> {
    let mut request =
        serde_json::to_vec(&json!({"id": "rebuild", "op": op, "params": params})).unwrap();
    request.push(b'\n');
    request
}

async fn rpc(client: &mut BufReader<UnixStream>, op: &str, params: Value) -> Response {
    let request = request_line(op, &params);
    assert!(request.len() <= crate::MAX_LINE_BYTES + 1);
    client.get_mut().write_all(&request).await.unwrap();
    let mut reply = String::new();
    client.read_line(&mut reply).await.unwrap();
    serde_json::from_str(&reply).unwrap()
}

fn result(reply: Response) -> Value {
    assert!(reply.ok, "{:?}", reply.error);
    reply.result.unwrap()
}

fn assert_error(reply: Response, code: ErrorCode, message: &str) {
    assert!(!reply.ok);
    assert!(reply.result.is_none());
    let error = reply.error.unwrap();
    assert_eq!(
        std::mem::discriminant(&error.code),
        std::mem::discriminant(&code)
    );
    assert!(error.message.contains(message), "{}", error.message);
}

async fn begin(client: &mut BufReader<UnixStream>, chunks: u32) -> String {
    let reply = result(rpc(client, "system.rebuild_begin", json!({"chunks": chunks})).await);
    reply["session_id"].as_str().unwrap().to_owned()
}

fn session_plan(id: &str) -> Value {
    json!({"session_id": id, "dry_run": true})
}

#[tokio::test]
async fn chunked_state_larger_than_one_line_matches_the_inline_plan() {
    let fixture = Fixture::new(false);
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    fixture.write(stale, MANAGED_MARKER);
    let ops = Arc::new(Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    ));
    let mut client = connect(ops.clone());
    let id = begin(&mut client, 3).await;
    let accounts = json!([{"user": "alice", "suspended": false}]);
    let sites: Vec<_> = (0..5_000)
        .map(|i| json!({"user": "alice", "php": "8.3", "domain": format!("hosted-site-{i}.example.com"), "aliases": [
            format!("www.hosted-site-{i}.example.com"),
            format!("app.hosted-site-{i}.example.com"),
            format!("shop.hosted-site-{i}.example.com"),
            format!("blog.hosted-site-{i}.example.com"),
        ]}))
        .collect();
    let inline = json!({"dry_run": true, "accounts": accounts, "sites": sites});
    let line = request_line("system.rebuild", &inline);
    assert!(line.len() > crate::MAX_LINE_BYTES + 1);
    client
        .get_mut()
        .write_all(&line[..crate::MAX_LINE_BYTES + 1])
        .await
        .unwrap();
    let mut reply = String::new();
    client.read_line(&mut reply).await.unwrap();
    assert_error(
        serde_json::from_str(&reply).unwrap(),
        ErrorCode::Validation,
        "exceeds 1 MiB",
    );

    let mut client = connect(ops.clone());
    for (index, sites) in sites.chunks(2_000).enumerate() {
        // The account arrives in the final chunk, after the sites that refer to it.
        let accounts = if index == 2 {
            accounts.clone()
        } else {
            json!([])
        };
        let params =
            json!({"session_id": id, "index": index, "accounts": accounts, "sites": sites});
        assert_eq!(
            result(rpc(&mut client, "system.rebuild_append", params).await),
            json!({"next_index": index + 1})
        );
    }
    let state = ops
        .rebuild_sessions
        .complete(&id, deadline())
        .await
        .unwrap();
    let (_, RebuildInput::Inline(inline)) =
        validate::rebuild_input_params(inline.as_object().unwrap()).unwrap()
    else {
        unreachable!()
    };
    // Run the large comparison on the isolated fixture without holding the
    // process-wide lock used by the timing-sensitive config transaction tests.
    let preview_state = |state| {
        plan(
            &fixture.fs,
            state,
            Instant::now() + crate::REQUEST_TIMEOUT,
            system_domains,
        )
        .unwrap()
        .response()
    };
    let preview = preview_state(&state);
    let expected = preview_state(&inline);
    assert_eq!(preview, expected);
    assert_eq!(preview["create"].as_array().unwrap().len(), 5_001);
    assert_eq!(preview["delete"], json!([stale]));
    assert_eq!(fs::read(fixture.path(stale)).unwrap(), MANAGED_MARKER);
    assert!(!fixture.path(JOURNAL_DIR).exists());
}

#[tokio::test]
async fn gaps_duplicates_and_replaced_ids_cannot_produce_a_plan() {
    let fixture = Fixture::new(false);
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    fixture.write(stale, MANAGED_MARKER);
    let ops = Arc::new(Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    ));
    let mut client = connect(ops);
    let id = begin(&mut client, 2).await;
    let chunk =
        |id: &str, index| json!({"session_id": id, "index": index, "accounts": [], "sites": []});
    assert_error(
        rpc(&mut client, "system.rebuild_append", chunk(&id, 1)).await,
        ErrorCode::Conflict,
        "index",
    );
    assert_eq!(
        result(rpc(&mut client, "system.rebuild_append", chunk(&id, 0)).await),
        json!({"next_index": 1})
    );
    assert_error(
        rpc(&mut client, "system.rebuild_append", chunk(&id, 0)).await,
        ErrorCode::Conflict,
        "index",
    );
    assert_error(
        rpc(&mut client, "system.rebuild", session_plan(&id)).await,
        ErrorCode::Conflict,
        "incomplete",
    );
    assert_error(
        rpc(&mut client, "system.rebuild", json!({"session_id": id})).await,
        ErrorCode::Conflict,
        "incomplete",
    );
    assert_eq!(fs::read(fixture.path(stale)).unwrap(), MANAGED_MARKER);
    assert!(!fixture.path(JOURNAL_DIR).exists());
    assert_eq!(
        result(rpc(&mut client, "system.rebuild_append", chunk(&id, 1)).await),
        json!({"next_index": 2})
    );
    assert_error(
        rpc(&mut client, "system.rebuild_append", chunk(&id, 2)).await,
        ErrorCode::Conflict,
        "index",
    );
    assert_eq!(
        result(rpc(&mut client, "system.rebuild", session_plan(&id)).await)["delete"],
        json!([stale])
    );

    let replacement = begin(&mut client, 1).await;
    assert_ne!(id, replacement);
    assert_error(
        rpc(&mut client, "system.rebuild", session_plan(&id)).await,
        ErrorCode::NotFound,
        "missing or expired",
    );
    assert_error(
        rpc(&mut client, "system.rebuild_append", chunk(&id, 0)).await,
        ErrorCode::NotFound,
        "missing or expired",
    );
    assert_error(
        rpc(&mut client, "system.rebuild", session_plan(&replacement)).await,
        ErrorCode::Conflict,
        "incomplete",
    );
    assert_eq!(fs::read(fixture.path(stale)).unwrap(), MANAGED_MARKER);
}

#[tokio::test(start_paused = true)]
async fn expiry_is_measured_from_begin_even_after_a_successful_append() {
    let fixture = Fixture::new(false);
    let stale = "/etc/nginx/lpanel/sites/stale.example.com.off";
    fixture.write(stale, MANAGED_MARKER);
    let ops = Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    );
    let sessions = &ops.rebuild_sessions;
    let params = json!({"chunks": 1});
    let started = sessions
        .begin(params.as_object().unwrap(), deadline())
        .await
        .unwrap();
    let id = started["session_id"].as_str().unwrap();
    tokio::time::advance(session::SESSION_TTL - Duration::from_secs(1)).await;
    let chunk = json!({"session_id": id, "index": 0, "accounts": [], "sites": []});
    let chunk = chunk.as_object().unwrap();
    sessions.append(chunk, deadline()).await.unwrap();
    assert!(sessions.complete(id, deadline()).await.is_ok());
    tokio::time::advance(Duration::from_secs(1)).await;
    let apply = json!({"session_id": id});
    assert!(matches!(
        dispatch(&ops, apply.as_object().unwrap(), deadline()).await,
        Err(ResponseError {
            code: ErrorCode::NotFound,
            ..
        })
    ));
    assert_eq!(fs::read(fixture.path(stale)).unwrap(), MANAGED_MARKER);
    assert!(!fixture.path(JOURNAL_DIR).exists());
    assert!(matches!(
        sessions.complete(id, deadline()).await,
        Err(ResponseError {
            code: ErrorCode::NotFound,
            ..
        })
    ));
    assert!(matches!(
        sessions.append(chunk, deadline()).await,
        Err(ResponseError {
            code: ErrorCode::NotFound,
            ..
        })
    ));
}

#[tokio::test]
async fn invalid_chunk_fields_are_rejected_without_advancing_the_session() {
    let fixture = Fixture::new(false);
    let ops = Arc::new(Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    ));
    let mut client = connect(ops.clone());
    let id = begin(&mut client, 1).await;
    let accounts = json!([{"user": "alice", "suspended": false}]);
    let sites = json!([{"user": "alice", "domain": "EXAMPLE.COM", "php": "8.3",
        "aliases": ["WWW.EXAMPLE.COM", "bücher.example.com"]}]);
    let chunk = json!({"session_id": id, "index": 0, "accounts": accounts, "sites": sites});
    for (field, value, message) in [
        ("/accounts/0/user", json!("../alice"), "username:"),
        ("/accounts/0/user", json!("root"), "reserved account name"),
        ("/sites/0/user", json!("ALICE"), "username:"),
        ("/sites/0/domain", json!("127.0.0.1"), "IP addresses"),
        (
            "/sites/0/aliases/1",
            json!(format!("{}.example.com", "a".repeat(64))),
            "invalid DNS name",
        ),
        ("/sites/0/php", json!("8.3/../"), "major.minor"),
    ] {
        let mut invalid = chunk.clone();
        *invalid.pointer_mut(field).unwrap() = value;
        assert_error(
            rpc(&mut client, "system.rebuild_append", invalid).await,
            ErrorCode::Validation,
            message,
        );
    }
    assert_error(
        rpc(&mut client, "system.rebuild", session_plan(&id)).await,
        ErrorCode::Conflict,
        "incomplete",
    );
    assert_eq!(
        result(rpc(&mut client, "system.rebuild_append", chunk).await),
        json!({"next_index": 1})
    );
    let state = ops
        .rebuild_sessions
        .complete(&id, deadline())
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(state.as_ref()).unwrap(),
        json!({"accounts": accounts, "sites": sites})
    );
}

#[tokio::test]
async fn an_oversize_chunk_cannot_complete_the_session() {
    let fixture = Fixture::new(false);
    let ops = Arc::new(Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    ));
    let mut client = connect(ops);
    let accounts = json!([]);
    let label = "a".repeat(60);
    let aliases: Vec<_> = (0..4_500)
        .map(|i| format!("alias-{i}.{label}.{label}.{label}.example.com"))
        .collect();
    let sites =
        json!([{"user": "alice", "domain": "example.com", "php": "8.3", "aliases": aliases}]);
    let chunk_bytes = serde_json::to_vec(&json!({"accounts": accounts, "sites": sites}))
        .unwrap()
        .len();
    let accepted = (session::MAX_SESSION_BYTES / chunk_bytes) as u32;
    let id = begin(&mut client, accepted + 1).await;
    let mut chunk = json!({"session_id": id, "accounts": accounts, "sites": sites});
    for index in 0..accepted {
        chunk["index"] = json!(index);
        assert_eq!(
            result(rpc(&mut client, "system.rebuild_append", chunk.clone()).await),
            json!({"next_index": index + 1})
        );
    }
    chunk["index"] = json!(accepted);
    assert_error(
        rpc(&mut client, "system.rebuild_append", chunk).await,
        ErrorCode::Validation,
        "exceeds 16 MiB",
    );
    assert_error(
        rpc(&mut client, "system.rebuild", session_plan(&id)).await,
        ErrorCode::Conflict,
        "incomplete",
    );
}
