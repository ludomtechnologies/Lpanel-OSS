use super::*;
use crate::site::page_cache as cache;
use crate::templates::{self, VhostRules};

async fn apply(fixture: &Fixture, purge: bool, params: Value) -> Result<Value, ResponseError> {
    cache::dispatch_with_env(
        &fixture.ops,
        params.as_object().unwrap(),
        purge,
        Instant::now() + Duration::from_secs(20),
        original_system_domains,
    )
    .await
}

fn render(fs: &FsRoot, domain: &str, policy: &cache::Policy) -> templates::RenderedConfig {
    templates::render_vhost_with_saved_policy(
        fs,
        "alice",
        domain,
        SiteAttachments::aliases_only(&[]),
        false,
        VhostRules {
            page_cache: Some(policy),
            ..Default::default()
        },
    )
    .unwrap()
}

#[tokio::test]
async fn nginx_page_cache_is_site_scoped_and_bypasses_private_requests() {
    let fixture = Fixture::new([]);
    let fs = &fixture.ops.fs;
    let policy = cache::Policy::new(78, true).unwrap();
    let first = render(fs, "example.com", &policy).contents;
    let second = render(fs, "other.example.com", &policy).contents;
    let key = |body: &str| {
        body.lines()
            .find_map(|line| line.strip_prefix("fastcgi_cache_path "))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    assert_ne!(key(&first), key(&second));
    let id = cache::cache_id("alice", "example.com");
    for directive in [
        "max_size=59904k",
        ":3m max_size",
        "$http_cookie$http_authorization",
        "$http_transfer_encoding",
        "map \"$request_method:$content_length\"",
        "\"GET:\" 0;",
        "\"GET:0\" 0;",
        "fastcgi_request_buffering on;",
        "(?=.{1,1024}$)/(?!/)",
        "wp-admin|wp-json|cart|checkout|my-account",
        "wp-login|wp-cron",
        "fastcgi_no_cache 1;",
        "$scheme|$host|$http_host|$request_uri",
        "X-Lpanel-Cache $upstream_cache_status",
        "use_temp_path=off",
    ] {
        assert!(first.contains(directive), "missing {directive}");
    }
    assert_eq!(
        key(&first),
        format!("/var/cache/lpanel-page-cache/site-{id}/cache")
    );
    let bypass = first
        .lines()
        .find(|line| line.contains("fastcgi_cache_bypass "))
        .unwrap();
    for predicate in [
        "_unaddressable",
        "_headers",
        "_method_body",
        "_unsafe_script",
        "$lpanel_cache_private",
    ] {
        assert!(bypass.contains(predicate), "missing {predicate}");
    }
    let path_at_limit = format!("/{}", "a".repeat(1023));
    assert!(validate::page_cache::path(&path_at_limit).is_ok());
    assert!(validate::page_cache::path(&format!("{path_at_limit}a")).is_err());
    assert!(validate::page_cache::path("/path?q=1").is_err());
}

#[tokio::test]
async fn nginx_requires_opt_in_and_respects_response_opt_outs_in_both_requests() {
    let fixture = Fixture::new([]);
    let fs = &fixture.ops.fs;
    let app = render(fs, "example.com", &cache::Policy::new(25, false).unwrap()).contents;
    let wordpress = render(fs, "example.com", &cache::Policy::new(25, true).unwrap()).contents;
    assert!(!app.contains("wp-admin"));
    assert!(!app.contains("^text/html"));
    assert!(wordpress.contains("^text/html"));
    for config in [&app, &wordpress] {
        for rule in [
            "public|s-maxage=",
            "map $upstream_http_x_accel_expires ",
            "(?:private|no-store|no-cache)",
            "map $upstream_http_vary ",
            "(?:accept|accept-language|accept-encoding)",
            "$upstream_http_set_cookie$upstream_http_x_accel_redirect",
            "(?:200|301|404):(?:0|[1-9][0-9]{0,4})",
            "fastcgi_ignore_headers X-Accel-Buffering X-Accel-Redirect;",
        ] {
            assert!(config.contains(rule), "missing {rule}");
        }
        let fill_guard = config
            .lines()
            .find(|line| line.contains("$request_completion:"))
            .unwrap();
        let writer_guard = config
            .lines()
            .find(|line| line.contains("fastcgi_no_cache $"))
            .unwrap();
        for predicate in [
            "_unbounded",
            "_no_opt_in",
            "_private_response",
            "_unsafe_vary",
            "_session_response",
        ] {
            assert!(fill_guard.contains(predicate));
            assert!(writer_guard.contains(predicate));
        }
    }
}

#[tokio::test]
async fn page_cache_refuses_to_publish_on_shared_storage() {
    let fixture = Fixture::new([]);
    let config = templates::render_vhost(
        &fixture.ops.fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&[]),
        false,
    )
    .unwrap();
    fixture
        .ops
        .fs
        .write_atomic(
            &config.path,
            config.contents.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
    fs::create_dir_all(fixture.path("/var/cache/lpanel-page-cache")).unwrap();
    let params = json!({"user": "alice", "domain": "example.com", "size_mb": 25});
    let error = cache::dispatch_with_env(
        &fixture.ops,
        params.as_object().unwrap(),
        false,
        Instant::now() + Duration::from_secs(10),
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains("enforced project quotas"));
    assert_eq!(
        fs::read_to_string(fixture.path(VHOST)).unwrap(),
        config.contents
    );
    assert_eq!(
        fs::read_dir(fixture.path("/var/cache/lpanel-page-cache"))
            .unwrap()
            .count(),
        0
    );
}

#[tokio::test]
async fn purging_a_url_or_site_leaves_other_vhosts_untouched() {
    let fixture = Fixture::with_outputs((0..3).flat_map(|_| {
        [
            output(0),
            output(0),
            active(),
            active(),
            output(0),
            active(),
        ]
    }));
    let fs = &fixture.ops.fs;
    let waf = validate::waf::Policy {
        mode: validate::waf::Mode::DetectionOnly,
        paranoia_level: 2,
        exclusions: vec![920350],
        log_id: "b".repeat(32),
    };
    let mut first = templates::render_vhost_with_saved_policy(
        fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&[]),
        false,
        VhostRules {
            page_cache: Some(&cache::Policy::new(25, false).unwrap()),
            waf: Some(&waf),
            ..Default::default()
        },
    )
    .unwrap();
    let traffic_id = "a".repeat(32);
    crate::traffic::enable_logging(&mut first.contents, "example.com", &traffic_id).unwrap();
    let other = render(
        fs,
        "other.example.com",
        &cache::Policy::new(100, false).unwrap(),
    );
    for config in [&first, &other] {
        fs.write_atomic(
            &config.path,
            config.contents.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
    }
    let original = cache::read(fs, "alice", "example.com")
        .unwrap()
        .unwrap()
        .marker()
        .unwrap();
    for bad in [
        "//other.example.com/",
        "/page?q=private",
        "/broken%zz",
        "/x/$host",
    ] {
        let error = apply(
            &fixture,
            true,
            json!({"user": "alice", "domain":"example.com", "path":bad}),
        )
        .await
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Validation));
    }
    let path = json!({"user": "alice", "domain": "example.com", "path": "/News%2f+(1).html"});
    assert_eq!(
        apply(&fixture, true, path).await.unwrap(),
        json!({"purged": true})
    );
    let updated = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert!(updated.contains(r#""~^/News%2f\+\(1\)\.html$""#));
    assert_eq!(
        crate::traffic::logging_id(updated.as_bytes()),
        Some(traffic_id.as_str())
    );
    assert_eq!(
        crate::site::waf::read_policy(fs, "alice", "example.com").unwrap(),
        Some(waf)
    );
    let policy = cache::read(fs, "alice", "example.com").unwrap().unwrap();
    let default_generation = |marker: &str| {
        let (_, state) = marker.split_once(": ").unwrap();
        serde_json::from_str::<Value>(state).unwrap()["generation"].clone()
    };
    let patched = policy.marker().unwrap();
    assert_eq!(default_generation(&original), default_generation(&patched));
    let long_path = format!("/{}", "a".repeat(validate::page_cache::MAX_PATH - 1));
    let params = json!({"user": "alice", "domain": "example.com", "path": long_path});
    assert_eq!(
        apply(&fixture, true, params).await.unwrap(),
        json!({"purged": true})
    );
    assert!(
        cache::read(fs, "alice", "example.com")
            .unwrap()
            .unwrap()
            .marker()
            .unwrap()
            .contains(&long_path)
    );
    assert_eq!(
        apply(
            &fixture,
            true,
            json!({"user": "alice", "domain": "example.com"})
        )
        .await
        .unwrap(),
        json!({"purged": true})
    );
    let purged = cache::read(fs, "alice", "example.com")
        .unwrap()
        .unwrap()
        .marker()
        .unwrap();
    assert_ne!(default_generation(&patched), default_generation(&purged));
    assert!(!purged.contains("/News"));
    assert_eq!(
        fs::read_to_string(fixture.path(other.path.to_str().unwrap())).unwrap(),
        other.contents
    );
}

#[tokio::test]
async fn invalid_page_cache_config_rolls_back_and_preserves_the_site() {
    let mut fixture = Fixture::with_outputs([0, 1, 0].map(output));
    let quotas = Arc::new(cache::FakeQuotas::default());
    fixture.ops.fs.page_cache_quotas = Some(quotas.clone());
    let id = cache::cache_id("alice", "example.com");
    quotas.set(&id, 32);
    let initial = render(
        &fixture.ops.fs,
        "example.com",
        &cache::Policy::new(32, false).unwrap(),
    );
    fixture
        .ops
        .fs
        .write_atomic(
            &initial.path,
            initial.contents.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
    let error = apply(
        &fixture,
        false,
        json!({"user": "alice", "domain":"example.com", "size_mb":64}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(
        fs::read_to_string(fixture.path(VHOST)).unwrap(),
        initial.contents
    );
    assert!(quotas.has_size(&id, 32));
}

#[tokio::test]
async fn page_cache_quota_and_vhost_roll_back_on_quota_or_reload_failure() {
    for quota_failure in [true, false] {
        let outputs = if quota_failure {
            vec![output(0), output(0), output(0)]
        } else {
            vec![
                output(0),
                output(0),
                active(),
                active(),
                output(1),
                output(0),
                active(),
                output(0),
                active(),
            ]
        };
        let mut fixture = Fixture::with_outputs(outputs);
        let fs = &mut fixture.ops.fs;
        let quotas = Arc::new(cache::FakeQuotas::default());
        fs.page_cache_quotas = Some(quotas.clone());
        let id = cache::cache_id("alice", "example.com");
        // Use the live snapshot even if the saved size differs from it.
        quotas.set(&id, 37);
        let initial = render(fs, "example.com", &cache::Policy::new(32, false).unwrap());
        fs.write_atomic(
            &initial.path,
            initial.contents.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
        if quota_failure {
            quotas.fail_next_write();
        }
        let error = apply(
            &fixture,
            false,
            json!({"user": "alice", "domain": "example.com", "size_mb": 10}),
        )
        .await
        .unwrap_err();
        if quota_failure {
            assert!(
                error.message.contains("injected quota readback failure"),
                "{error:?}"
            );
        } else {
            assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
            assert!(error.message.contains("nginx apply"), "{error:?}");
        }
        assert!(quotas.has_size(&id, 37));
        assert_eq!(
            fs::read_to_string(fixture.path(VHOST)).unwrap(),
            initial.contents
        );
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn plan_reconciliation_rolls_back_every_sites_quota_and_generation() {
    let mut fixture = Fixture::with_outputs([output(0), active(), output(1), output(0)]);
    let boot_id = fixture.path("proc/sys/kernel/random/boot_id");
    fs::create_dir_all(boot_id.parent().unwrap()).unwrap();
    fs::write(boot_id, "b66b4bd0-60ce-4faf-ad43-d364c421a621\n").unwrap();
    let quotas = Arc::new(cache::FakeQuotas::default());
    fixture.ops.fs.page_cache_quotas = Some(quotas.clone());
    let fs = &fixture.ops.fs;
    let domains = ["example.com", "other.example.com"];
    let mut before = Vec::new();
    let mut sites = Vec::new();
    for domain in domains {
        quotas.set(&cache::cache_id("alice", domain), 32);
        let config = render(fs, domain, &cache::Policy::new(32, false).unwrap());
        fs.write_atomic(
            &config.path,
            config.contents.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
        before.push(config);
        sites.push(json!({
            "user": "alice", "domain": domain, "php": "8.3", "page_cache_mb": 10
        }));
    }
    let request =
        json!({"dry_run": false, "page_cache_only": true, "accounts": [], "sites": sites});
    let error = crate::rebuild::dispatch_with_env(
        &fixture.ops,
        request.as_object().unwrap(),
        Instant::now() + Duration::from_secs(20),
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    for (domain, config) in domains.into_iter().zip(before) {
        assert!(quotas.has_size(&cache::cache_id("alice", domain), 32));
        assert_eq!(
            fs::read_to_string(fixture.path(config.path.to_str().unwrap())).unwrap(),
            config.contents
        );
    }
    assert!(fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn cache_writes_are_isolated_from_client_responses_and_admitted_per_site() {
    let fixture = Fixture::new([]);
    let contents = render(
        &fixture.ops.fs,
        "example.com",
        &cache::Policy::new(1, false).unwrap(),
    )
    .contents;
    let id = cache::cache_id("alice", "example.com");
    let (foreground, writer) = contents.split_once("# nginx workers alone").unwrap();
    assert!(foreground.contains("min_free=256m inactive=5m use_temp_path=off;"));
    assert!(!contents.contains("fastcgi_temp_path"));
    assert!(foreground.contains("fastcgi_max_temp_file_size 0;"));
    assert!(foreground.contains("fastcgi_buffering off;"));
    assert!(foreground.contains("fastcgi_no_cache 1;"));
    assert!(foreground.contains(&format!("post_action @lpc_{id}_fill;")));
    assert!(foreground.contains("~^OK:GET:(?:MISS|EXPIRED):0+$ 1;"));
    assert!(foreground.contains(&format!("if ($lpc_{id}_fill = 0) {{ return 204; }}")));
    assert!(!foreground.contains("    limit_conn "));
    let socket = format!("/var/cache/lpanel-page-cache/site-{id}/fill/socket");
    assert!(foreground.contains(&format!("proxy_pass http://unix:{socket};")));
    assert!(writer.contains(&format!("listen unix:{socket};")));
    assert!(foreground.contains(&format!("default lpc_{id};")));
    assert!(foreground.contains(&format!(
        "limit_conn_zone $lpc_{id}_site zone=lpc_{id}_fills:512k;"
    )));
    assert!(writer.contains(&format!("limit_conn lpc_{id}_fills 8;")));
    assert!(writer.contains("fastcgi_ignore_client_abort on;"));
    assert!(writer.contains("fastcgi_buffering on;"));
}

#[tokio::test]
async fn keeping_the_saved_cache_size_repairs_live_quota_drift() {
    let mut fixture = Fixture::with_outputs([
        output(0),
        output(0),
        active(),
        active(),
        output(0),
        active(),
    ]);
    let quotas = Arc::new(cache::FakeQuotas::default());
    let fs = &mut fixture.ops.fs;
    fs.page_cache_quotas = Some(quotas.clone());
    let id = cache::cache_id("alice", "example.com");
    quotas.set(&id, 64);
    let initial = render(fs, "example.com", &cache::Policy::new(32, false).unwrap());
    fs.write_atomic(
        &initial.path,
        initial.contents.as_bytes(),
        0o644,
        agent_owner(),
    )
    .unwrap();
    assert_eq!(
        apply(
            &fixture,
            false,
            json!({"user": "alice", "domain": "example.com", "size_mb": 32})
        )
        .await
        .unwrap(),
        json!({"size_mb": 32})
    );
    assert!(quotas.has_size(&id, 32));
    assert_ne!(
        fs::read_to_string(fixture.path(VHOST)).unwrap(),
        initial.contents
    );
    assert_eq!(fixture.runner.calls().len(), 6);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn resizing_a_suspended_cache_only_updates_the_saved_vhost() {
    let mut fixture = Fixture::new([0, 0, 0]);
    let quotas = Arc::new(cache::FakeQuotas::default());
    fixture.ops.fs.page_cache_quotas = Some(quotas.clone());
    let id = cache::cache_id("alice", "example.com");
    quotas.set(&id, 32);
    let fs = &fixture.ops.fs;
    let initial = render(fs, "example.com", &cache::Policy::new(32, false).unwrap());
    let suspended = templates::render_vhost(
        fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&[]),
        true,
    )
    .unwrap();
    let saved = initial.path.with_extension("off");
    for (path, contents) in [
        (&saved, &initial.contents),
        (&suspended.path, &suspended.contents),
    ] {
        fs.write_atomic(path, contents.as_bytes(), 0o644, agent_owner())
            .unwrap();
    }
    let mut account: Value =
        serde_json::from_slice(&fs::read(fixture.path(RECORD)).unwrap()).unwrap();
    account["state"]["suspended"] = json!(true);
    fs.write_atomic(
        format!("/{RECORD}"),
        &serde_json::to_vec(&account).unwrap(),
        0o600,
        agent_owner(),
    )
    .unwrap();
    assert_eq!(
        cache::read(fs, "alice", "example.com")
            .unwrap()
            .unwrap()
            .size_mb,
        32
    );

    let result = apply(
        &fixture,
        false,
        json!({"user": "alice", "domain":"example.com", "size_mb":10}),
    )
    .await
    .unwrap();
    assert_eq!(result, json!({"size_mb": 10}));
    assert!(quotas.has_size(&id, 10));
    assert_eq!(
        cache::read(fs, "alice", "example.com")
            .unwrap()
            .unwrap()
            .size_mb,
        10
    );
    assert_eq!(
        fs::read_to_string(fixture.path(VHOST)).unwrap(),
        suspended.contents
    );
    assert!(
        fs::read_to_string(fixture.path(VHOST).with_extension("off"))
            .unwrap()
            .contains("max_size=7680k")
    );
    assert!(
        fixture
            .runner
            .calls()
            .iter()
            .all(|call| call.program == "/usr/sbin/nginx")
    );
}
