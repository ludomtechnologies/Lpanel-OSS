use super::*;
use crate::site::waf as site_waf;

const LOG_ID: &str = "00112233445566778899aabbccddeeff";

fn policy(mode: &str) -> Value {
    json!({
        "mode": mode, "paranoia_level": 3,
        "exclusions": [920350, 941320], "log_id": LOG_ID,
    })
}

#[tokio::test]
async fn validates_and_publishes_only_the_owned_vhost_and_rolls_back_rejected_policy() {
    let fixture = Fixture::with_outputs(
        [
            output(0),
            output(0),
            output(0),
            output(0),
            output(0),
            active(),
            output(0),
            active(),
        ]
        .into_iter()
        .chain([output(0), output(0), output(1), output(0), output(0)]),
    );
    let fs = &fixture.ops.fs;
    crate::modsecurity::enable_fixture(fs);
    let original = render_vhost(
        fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&["www.example.com".into()]),
        false,
    )
    .unwrap();
    fs::write(fixture.path(VHOST), &original.contents).unwrap();
    let deadline = || Instant::now() + Duration::from_secs(8);
    let params =
        json!({"user": "alice", "domain": "example.com", "policy": policy("detection_only")});
    let result = site_waf::set(
        &fixture.ops,
        params.as_object().unwrap(),
        deadline(),
        original_system_domains,
    )
    .await
    .unwrap();
    assert_eq!(
        result,
        json!({
            "enabled": true, "policy": policy("detection_only"),
            "inactive_reason": site_waf::STORAGE_MISSING,
        })
    );
    let published = fs::read_to_string(fixture.path(VHOST)).unwrap();
    let uid = fixture.owner.uid;
    let published_snapshot = published
        .replace(
            &format!(".lpanel-quota-{uid}.log"),
            ".lpanel-quota-<uid>.log",
        )
        .replace(
            &format!(".lpanel-bandwidth-{uid};"),
            ".lpanel-bandwidth-<uid>;",
        )
        .replace(
            &format!(".lpanel-bandwidth-rate-{uid})"),
            ".lpanel-bandwidth-rate-<uid>)",
        );
    insta::assert_snapshot!("waf_vhost", published_snapshot);
    let calls = fixture.runner.calls();
    let storage = crate::modsecurity::audit_storage_command();
    let prepared = calls
        .iter()
        .position(|call| call.program == storage.program && call.args == storage.args)
        .unwrap();
    let validated = calls
        .iter()
        .position(|call| call.program == "/usr/sbin/nginx" && call.args == ["-t"])
        .unwrap();
    assert!(prepared < validated);

    let rejected = json!({"user": "alice", "domain": "example.com", "policy": policy("on")});
    let error = site_waf::set(
        &fixture.ops,
        rejected.as_object().unwrap(),
        deadline(),
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::ConfigTestFailed));
    assert_eq!(fs::read_to_string(fixture.path(VHOST)).unwrap(), published);

    let rerender = crate::templates::render_vhost_with_tls(
        fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&["new.example.com".into()]),
        false,
        true,
    )
    .unwrap();
    let published_include = published
        .lines()
        .find(|line| line.contains("/server-"))
        .unwrap();
    assert!(
        rerender
            .contents
            .lines()
            .any(|line| line == published_include)
    );
    assert!(
        rerender
            .contents
            .contains("server_name example.com new.example.com;")
    );
    let suspended =
        render_vhost(fs, "alice", "example.com", SiteAttachments::default(), true).unwrap();
    assert!(suspended.contents.contains(site_waf::OFF_INCLUDE));
    assert!(!suspended.contents.contains("modsecurity_rules"));

    let foreign = json!({"user": "alice", "domain": "other.example.com"});
    fs::write(
        fixture.path("etc/nginx/lpanel/sites/other.example.com.conf"),
        "# managed-by: lpanel\n# lpanel-account: bob\nserver { server_name other.example.com; }\n",
    )
    .unwrap();
    assert!(
        site_waf::inspect(
            &fixture.ops,
            foreign.as_object().unwrap(),
            deadline(),
            true,
            original_system_domains
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn resaving_off_overrides_the_parent_nginx_setting_after_validation() {
    let fixture = Fixture::with_outputs([
        output(0),
        output(0),
        output(0),
        active(),
        output(0),
        active(),
    ]);
    let fs = &fixture.ops.fs;
    let policy: lpanel_proto::validate::waf::Policy =
        serde_json::from_value(policy("off")).unwrap();
    let legacy = render_vhost(
        fs,
        "alice",
        "example.com",
        SiteAttachments::default(),
        false,
    )
    .unwrap();
    assert!(!legacy.contents.contains("waf-enabled"));
    fs::write(fixture.path(VHOST), legacy.contents).unwrap();
    fs::write(
        fixture.path("etc/nginx/nginx.conf"),
        "events {}\nhttp {\n    modsecurity on;\n    include /etc/nginx/lpanel/sites/*.conf;\n}\n",
    )
    .unwrap();
    let params = json!({"user": "alice", "domain": "example.com", "policy": policy});
    let deadline = || Instant::now() + Duration::from_secs(8);
    let result = site_waf::set(
        &fixture.ops,
        params.as_object().unwrap(),
        deadline(),
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(matches!(result.code, ErrorCode::Conflict));

    crate::modsecurity::enable_fixture(fs);
    let result = site_waf::set(
        &fixture.ops,
        params.as_object().unwrap(),
        deadline(),
        original_system_domains,
    )
    .await
    .unwrap();
    assert_eq!(result["policy"]["mode"], "off");
    let published = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert_eq!(published.matches(site_waf::OFF_INCLUDE).count(), 1);
    assert!(published.find("server {").unwrap() < published.find(site_waf::OFF_INCLUDE).unwrap());
    assert!(!published.contains("modsecurity_rules"));
    assert!(
        fixture
            .runner
            .calls()
            .iter()
            .any(|call| call.program == "/usr/sbin/nginx" && call.args == ["-t"])
    );
    let rerendered = render_vhost(
        fs,
        "alice",
        "example.com",
        SiteAttachments::default(),
        false,
    )
    .unwrap();
    assert_eq!(rerendered.contents, published);
}
