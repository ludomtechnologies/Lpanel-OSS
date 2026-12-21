use super::*;
use crate::site::images;

#[tokio::test]
async fn optimization_uses_the_tenant_identity_and_a_bounded_service() {
    let summary = json!({
        "dry_run": true, "examined": 1, "optimized": 1, "webp": 0, "skipped": 0,
        "saved_bytes": 10, "webp_bytes": 0, "partial": false, "next_offset": null,
        "originals": null,
    });
    let fixture = Fixture::with_outputs(successful_change().chain([
        Output {
            stdout: serde_json::to_vec(&json!({"summary": summary, "cursor": []})).unwrap(),
            ..output(0)
        },
        output(0),
        service_state("inactive", ""),
    ]));
    fixture.create("example.com", &[]).await.unwrap();
    fs::create_dir_all(fixture.path("usr/bin")).unwrap();
    for codec in crate::php_versions::image_package::BINARIES {
        fixture
            .ops
            .fs
            .write_atomic(codec, b"stub", 0o755, agent_owner())
            .unwrap();
    }
    let body = json!({
        "user": "alice", "domain": "example.com", "dry_run": true, "webp": false,
        "account_uid": fixture.owner.uid,
    });
    assert_eq!(
        images::dispatch_with_env(
            &fixture.ops,
            body.as_object().unwrap(),
            images::Action::Optimize,
            Instant::now() + Duration::from_secs(105),
            original_system_domains,
        )
        .await
        .unwrap(),
        summary,
    );
    let calls = fixture.runner.calls();
    let service = calls
        .iter()
        .find(|command| command.program == "/usr/bin/systemd-run")
        .unwrap();
    assert!(
        service
            .args
            .contains(&format!("--uid={}", fixture.owner.uid).into())
    );
    assert!(
        service
            .args
            .contains(&format!("--gid={}", fixture.owner.gid).into())
    );
    assert!(
        service
            .args
            .contains(&"--property=PrivateNetwork=yes".into())
    );
    assert!(service.args.contains(&"--property=CPUQuota=50%".into()));
    assert!(
        service
            .args
            .contains(&"--property=RuntimeMaxSec=80s".into())
    );
    assert_eq!(&service.args[service.args.len() - 2..], ["true", "false"]);
}

#[tokio::test]
async fn a_failed_nginx_test_leaves_webp_serving_disabled() {
    let fixture = Fixture::new([0, 1, 0]);
    let fs = &fixture.ops.fs;
    let initial = crate::templates::render_vhost(
        fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&[]),
        false,
    )
    .unwrap();
    fs.write_atomic(
        &initial.path,
        initial.contents.as_bytes(),
        0o644,
        agent_owner(),
    )
    .unwrap();
    let pool = crate::templates::render_php_pool("alice", "8.3").unwrap();
    fs.write_atomic(&pool.path, pool.contents.as_bytes(), 0o644, agent_owner())
        .unwrap();
    let body = json!({"user": "alice", "domain": "example.com", "enabled": true, "account_uid": fixture.owner.uid});
    let error = images::dispatch_with_env(
        &fixture.ops,
        body.as_object().unwrap(),
        images::Action::Webp,
        Instant::now() + Duration::from_secs(20),
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path(VHOST)).unwrap(),
        initial.contents
    );
    assert!(!images::webp_enabled(fs, "alice", "example.com").unwrap());
    assert!(!fixture.path("etc/nginx/lpanel/image-variant.php").exists());
}

#[tokio::test]
async fn image_mutations_reject_a_reassigned_username() {
    let fixture = Fixture::with_outputs(successful_change());
    fixture.create("example.com", &[]).await.unwrap();
    fs::create_dir_all(fixture.path("usr/bin")).unwrap();
    for codec in crate::php_versions::image_package::BINARIES {
        fixture
            .ops
            .fs
            .write_atomic(codec, b"stub", 0o755, agent_owner())
            .unwrap();
    }
    let old_uid = fixture.owner.uid + 1;
    for (action, body) in [
        (
            images::Action::Optimize,
            json!({
                "user": "alice", "domain": "example.com", "account_uid": old_uid,
                "dry_run": true, "webp": false,
            }),
        ),
        (
            images::Action::Webp,
            json!({
                "user": "alice", "domain": "example.com", "account_uid": old_uid, "enabled": true,
            }),
        ),
    ] {
        let err = images::dispatch_with_env(
            &fixture.ops,
            body.as_object().unwrap(),
            action,
            Instant::now() + Duration::from_secs(105),
            original_system_domains,
        )
        .await
        .unwrap_err();
        assert!(matches!(err.code, ErrorCode::NotFound), "{err:?}");
    }
    assert!(
        fixture
            .runner
            .calls()
            .iter()
            .all(|command| command.program != "/usr/bin/systemd-run")
    );
}
