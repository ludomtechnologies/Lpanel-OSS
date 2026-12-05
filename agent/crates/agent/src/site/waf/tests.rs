use super::*;
use crate::site::agent_owner;

fn policy(value: &str) -> Policy {
    Policy {
        mode: Mode::On,
        paranoia_level: 3,
        exclusions: vec![920350],
        log_id: value.repeat(32),
    }
}

#[test]
fn hosted_vhost_loads_without_waf_module_or_mounts() {
    let result = templates::render_vhost_with_root_and_rules(
        "alice",
        "example.com",
        crate::templates::SiteAttachments::default(),
        false,
        false,
        "/var/www",
        VhostRules {
            waf: Some(&policy("a")),
            ..Default::default()
        },
    )
    .unwrap();
    let includes: Vec<_> = result
        .contents
        .lines()
        .filter(|line| line.contains("waf-enabled"))
        .collect();
    assert_eq!(includes.len(), 2);
    assert!(
        includes
            .iter()
            .all(|line| line.trim_end().ends_with(".con[f];"))
    );
    assert!(!result.contents.contains("modsecurity"));
    assert!(!result.contents.contains("/run/lpanel-waf/"));
    assert!(
        result
            .contents
            .contains("error_log /var/log/nginx/domains/example.com.error.log crit;")
    );
}

#[test]
fn audit_entries_are_redacted_and_scoped_to_each_site_incarnation() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let first = audit_directory("alice", "example.com", &policy("a"));
    assert_ne!(first, audit_directory("alice", "example.com", &policy("b")));
    assert_ne!(first, audit_directory("bob", "example.com", &policy("a")));
    assert_ne!(
        first,
        audit_directory("alice", "another.example.com", &policy("a"))
    );
    let record = json!({"transaction": {
        "time_stamp": "Thu Dec  3 18:53:09 2026",
        "client_ip": "2001:db8::12",
        "request": {"uri": "/checkout?token=private", "method": "POST",
            "headers": {"Authorization": "private"}, "body": "private"},
        "response": {"http_code": 403, "body": "private"},
        "messages": [{"message": "private", "details": {"ruleId": "920350", "data": "private"}}],
    }});
    let entry = audit_entry(record.to_string().as_bytes()).unwrap();
    assert_eq!(entry.client_ip.unwrap().to_string(), "2001:db8::12");
    assert_eq!(entry.path, "/checkout");
    assert_eq!(entry.rule_ids, [920350]);
    assert!(!serde_json::to_string(&entry).unwrap().contains("private"));
    assert!(recent_records(&fs, &first, audit_entry).unwrap().is_empty());
}

#[test]
fn boot_inventory_prepares_only_served_active_policies_and_retains_saved_audit_logs() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    fs.durable_protected_directory(Path::new(templates::SITES_DIR))
        .unwrap();
    let off = Policy {
        mode: Mode::Off,
        ..policy("c")
    };
    let long_domain = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let sites = [
        ("alice", long_domain.as_str(), "conf", policy("a"), true),
        ("bob", "example.net", "off", policy("b"), false),
        ("bob", "example.org", "conf", off, false),
    ];
    let mut expected = BTreeMap::new();
    for (user, domain, extension, policy, active) in sites {
        let vhost = templates::render_vhost_with_root_and_rules(
            user,
            domain,
            crate::templates::SiteAttachments::default(),
            false,
            false,
            "/var/www",
            VhostRules {
                waf: Some(&policy),
                waf_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        fs.write_atomic(
            vhost.path.with_extension(extension),
            vhost.contents.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
        expected.insert(
            audit_directory(user, domain, &policy),
            active.then_some(ActiveAuditSite {
                domain: domain.into(),
                policy,
            }),
        );
    }
    assert_eq!(audit_sites(&fs).unwrap(), expected);

    let saved = vhost_path("example.net").with_extension("off");
    let active = saved.with_extension("conf");
    std::fs::rename(
        root.path().join(saved.strip_prefix("/").unwrap()),
        root.path().join(active.strip_prefix("/").unwrap()),
    )
    .unwrap();
    assert_eq!(
        audit_sites(&fs).unwrap()[&audit_directory("bob", "example.net", &policy("b"))],
        Some(ActiveAuditSite {
            domain: "example.net".into(),
            policy: policy("b")
        })
    );
}

#[tokio::test]
async fn missing_waf_mount_is_visible_in_site_status_and_health_without_a_reload() {
    use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth};
    use std::{fs as std_fs, os::unix::fs::symlink, sync::Arc, time::Duration};

    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let runner = Arc::new(FakeRunner::new([]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    fs.durable_protected_directory(Path::new(templates::SITES_DIR))
        .unwrap();
    fs.durable_protected_directory(Path::new(AUDIT_DIR))
        .unwrap();
    symlink(AUDIT_DIR, fs.system_path(modsecurity::ENABLED)).unwrap();
    std_fs::create_dir_all(fs.system_path("/etc")).unwrap();
    std_fs::write(
        fs.system_path("/etc/passwd"),
        "alice:x:1200:1200::/home/alice:/usr/sbin/nologin\n",
    )
    .unwrap();
    let selected = policy("a");
    let disabled = Policy {
        mode: Mode::Off,
        ..policy("b")
    };
    for (domain, policy) in [("example.com", &selected), ("example.net", &disabled)] {
        let vhost = templates::render_vhost_with_root_and_rules(
            "alice",
            domain,
            crate::templates::SiteAttachments::default(),
            false,
            false,
            "/var/www",
            VhostRules {
                waf: Some(policy),
                waf_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        fs.write_atomic(vhost.path, vhost.contents.as_bytes(), 0o644, agent_owner())
            .unwrap();
    }
    // A leftover directory on the backing filesystem cannot stand in for the mount.
    let path = audit_directory("alice", "example.com", &selected);
    fs.durable_protected_directory(&path).unwrap();
    let issues = modsecurity::health(&fs);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].service, "example.com");
    assert_eq!(issues[0].message, STORAGE_MISSING);
    for (domain, reason) in [
        ("example.com", Some(STORAGE_MISSING)),
        ("example.net", None),
    ] {
        let response = inspect(
            &ops,
            json!({"user": "alice", "domain": domain})
                .as_object()
                .unwrap(),
            Instant::now() + Duration::from_secs(30),
            false,
            crate::site::tests::original_system_domains,
        )
        .await
        .unwrap();
        assert_eq!(response["enabled"], true);
        assert_eq!(response["inactive_reason"], json!(reason));
    }
    assert!(runner.calls().is_empty());
}
