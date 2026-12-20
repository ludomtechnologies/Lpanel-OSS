use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
};

use serde_json::json;
use tempfile::tempdir;
use time::macros::datetime;

use super::*;
use crate::templates::{SITES_DIR, vhost_path};

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REPLACEMENT: &str = "bbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DOMAIN: &str = "site.example.test";
const FIXTURE: &[u8] = include_bytes!("fixture.log");

#[test]
fn daily_ingest_commits_counts_and_offsets_and_ignores_retired_generations() {
    let root = tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let log = root
        .path()
        .join(traffic_log_path(DOMAIN, ID).trim_start_matches('/'));
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::set_permissions(log.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    crate::fs_root::test_syslog_directory(root.path());
    fs::write(&log, FIXTURE).unwrap();
    let dir = fs.durable_private_directory(Path::new(STORE)).unwrap();
    let mut geo = Some(None);
    let day = datetime!(2026-12-01 01:00 UTC);

    let read_month = |month| {
        let state = State::load(&fs, ID).unwrap().unwrap();
        json!(stats::report(month, Some(&state)))
    };
    assert!(!store::collect_site_with_budget(&fs, &dir, ID, DOMAIN, || day, &mut geo, 0).unwrap());
    let partial = read_month("2026-12");
    assert_eq!(partial["collected_at"], day.unix_timestamp());
    assert!(partial["processed_through"].is_null());
    assert_eq!(partial["totals"]["hits"], 0);
    store::collect_site(&fs, &dir, ID, DOMAIN, || day, &mut geo).unwrap();
    let dec = read_month("2026-12");
    assert_eq!(dec["processed_through"], day.unix_timestamp());
    assert_eq!(
        dec["totals"],
        json!({"hits": 4, "pages": 2, "visits": 3, "bytes": 110})
    );
    assert_eq!(dec["unique_visitors"], 2);
    assert_eq!(dec["days"]["1"], dec["totals"]);
    assert_eq!(
        dec["statuses"],
        json!({"200": 1, "201": 1, "304": 1, "404": 1})
    );
    assert_eq!(dec["top_pages"], json!([{"label": "/welcome", "count": 2}]));
    assert_eq!(dec["user_agents"][0]["label"], "Test \"Browser\"");
    assert_eq!(dec["countries"], Value::Null);
    let nov = read_month("2026-11");
    assert_eq!(
        nov["totals"],
        json!({"hits": 1, "pages": 1, "visits": 1, "bytes": 10})
    );
    assert_eq!(
        nov["referrers"],
        json!([{"label": "https://search.example.test", "count": 1}])
    );
    assert!(!nov.to_string().contains("secret"));

    let entry = format!(
        "{ID} {{\"ip\":\"192.0.2.10\",\"at\":\"2026-12-01T02:00:00Z\",\"method\":\"GET\",\"uri\":\"/after\",\"status\":\"200\",\"bytes\":\"12\",\"referer\":\"-\",\"agent\":\"Browser\",\"content_type\":\"text/html\"}}"
    );
    let rotated = log.with_extension("log.1");
    fs::rename(&log, &rotated).unwrap();
    fs::write(&log, entry.as_bytes()).unwrap();
    store::collect_site(
        &fs,
        &dir,
        ID,
        DOMAIN,
        || datetime!(2026-12-01 03:00 UTC),
        &mut geo,
    )
    .unwrap();
    assert_eq!(read_month("2026-12"), dec);
    let next_day = datetime!(2026-12-02 03:00 UTC);
    assert!(
        !store::collect_site_with_budget(&fs, &dir, ID, DOMAIN, || next_day, &mut geo, 0).unwrap()
    );
    assert_eq!(
        read_month("2026-12")["processed_through"],
        day.unix_timestamp()
    );
    store::collect_site(&fs, &dir, ID, DOMAIN, || next_day, &mut geo).unwrap();
    assert_eq!(read_month("2026-12")["totals"]["hits"], 4);
    assert_eq!(
        read_month("2026-12")["processed_through"],
        next_day.unix_timestamp()
    );
    writeln!(OpenOptions::new().append(true).open(&log).unwrap()).unwrap();
    store::collect_site(
        &fs,
        &dir,
        ID,
        DOMAIN,
        || datetime!(2026-12-03 03:00 UTC),
        &mut geo,
    )
    .unwrap();
    assert_eq!(read_month("2026-12")["totals"]["hits"], 5);
    assert_eq!(read_month("2026-12")["totals"]["bytes"], 122);

    assert!(State::load(&fs, REPLACEMENT).unwrap().is_none());
}

#[test]
fn collects_requests_written_after_the_sweep_started_without_crossing_the_snapshot() {
    let root = tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let dir = fs.durable_private_directory(Path::new(STORE)).unwrap();
    let log = root
        .path()
        .join(traffic_log_path(DOMAIN, ID).trim_start_matches('/'));
    let log_dir = log.parent().unwrap();
    fs::create_dir_all(log_dir).unwrap();
    fs::set_permissions(log_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let entry = |at| {
        format!(
            "{ID} {{\"ip\":\"192.0.2.10\",\"at\":\"{at}\",\"method\":\"GET\",\"uri\":\"/\",\"status\":\"200\",\"bytes\":\"12\",\"referer\":\"-\",\"agent\":\"Browser\",\"content_type\":\"text/html\"}}\n"
        )
    };
    // The sweep began at 01:00:00, before this site's log was opened.
    fs::write(&log, entry("2026-12-01T01:00:01Z")).unwrap();
    let totals = || {
        let state = State::load(&fs, ID).unwrap().unwrap();
        json!(stats::report("2026-12", Some(&state)))["totals"].clone()
    };
    let clock = || {
        // Nginx appends again between the length snapshot and the clock read.
        OpenOptions::new()
            .append(true)
            .open(&log)
            .unwrap()
            .write_all(entry("2026-12-01T01:00:02Z").as_bytes())
            .unwrap();
        datetime!(2026-12-01 01:00:02 UTC)
    };
    assert!(store::collect_site(&fs, &dir, ID, DOMAIN, clock, &mut Some(None)).unwrap());
    assert_eq!(
        totals(),
        json!({"hits": 1, "pages": 1, "visits": 1, "bytes": 12})
    );
    store::collect_site(
        &fs,
        &dir,
        ID,
        DOMAIN,
        || datetime!(2026-12-02 01:00 UTC),
        &mut Some(None),
    )
    .unwrap();
    assert_eq!(
        totals(),
        json!({"hits": 2, "pages": 2, "visits": 1, "bytes": 24})
    );
}

#[test]
fn logging_preserves_the_managed_headers_and_uses_a_literal_generation() {
    let mut config = format!(
        "# managed-by: lpanel\n# lpanel-account: alice\nserver {{\n    server_name {DOMAIN};\n    access_log {};\n}}\n# lpanel-create-request: {REPLACEMENT}\n",
        access_log_path(DOMAIN),
    );
    enable_logging(&mut config, DOMAIN, ID).unwrap();
    assert_eq!(logging_id(config.as_bytes()), Some(ID));
    assert!(config.starts_with("# managed-by: lpanel\n# lpanel-account: alice\n"));
    assert!(config.contains(&format!(
        "log_format lpanel_traffic_{ID} escape=json '{ID} "
    )));
    assert!(config.contains(&format!(
        "    access_log {} lpanel_traffic_{ID};",
        traffic_log_path(DOMAIN, ID)
    )));
    assert_ne!(
        traffic_log_path(DOMAIN, ID),
        traffic_log_path(DOMAIN, REPLACEMENT)
    );
    assert!(config.ends_with(&format!("# lpanel-create-request: {REPLACEMENT}\n")));

    let root = tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    fs::create_dir_all(fs.system_path(SITES_DIR)).unwrap();
    let path = root
        .path()
        .join(vhost_path(DOMAIN).strip_prefix("/").unwrap());
    fs::write(&path, config).unwrap();
    assert_eq!(
        site::traffic_identity(&fs, "alice", DOMAIN)
            .unwrap()
            .as_deref(),
        Some(ID)
    );
    assert!(site::traffic_identity(&fs, "other", DOMAIN).is_err());
    fs::rename(&path, path.with_extension("off")).unwrap();
    assert_eq!(
        site::traffic_identity(&fs, "alice", DOMAIN)
            .unwrap()
            .as_deref(),
        Some(ID)
    );
}

#[test]
fn log_ingest_refuses_links_even_in_the_private_log_directory() {
    let root = tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let log = root
        .path()
        .join(traffic_log_path(DOMAIN, ID).trim_start_matches('/'));
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::set_permissions(log.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    let outside = root.path().join("outside");
    fs::write(&outside, FIXTURE).unwrap();
    let dir = fs.durable_private_directory(Path::new(STORE)).unwrap();
    let now = || datetime!(2026-12-02 01:00 UTC);
    symlink(&outside, &log).unwrap();
    assert!(store::collect_site(&fs, &dir, ID, DOMAIN, now, &mut Some(None)).is_err());
    fs::remove_file(&log).unwrap();
    fs::hard_link(&outside, &log).unwrap();
    assert!(store::collect_site(&fs, &dir, ID, DOMAIN, now, &mut Some(None)).is_err());
}

#[tokio::test]
async fn migration_validates_and_reloads_once_and_bypasses_large_legacy_logs() {
    use std::{
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
    };

    use crate::{command::test_support::HostedRunner, config_txn::RecoveryHealth};

    let root = tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    fs::create_dir_all(fs.system_path(SITES_DIR)).unwrap();
    let path = root
        .path()
        .join(vhost_path(DOMAIN).strip_prefix("/").unwrap());
    let legacy = format!(
        "# managed-by: lpanel\n# lpanel-account: alice\nserver {{\n    server_name {DOMAIN};\n    access_log {};\n    error_log {};\n}}\n",
        access_log_path(DOMAIN),
        crate::templates::legacy_error_log_path(DOMAIN),
    );
    fs::write(&path, &legacy).unwrap();
    let legacy_log = root
        .path()
        .join(access_log_path(DOMAIN).trim_start_matches('/'));
    let log_dir = legacy_log.parent().unwrap();
    fs::create_dir_all(log_dir).unwrap();
    fs::set_permissions(log_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let legacy_rotation = legacy_log.with_extension("log.1");
    let legacy_size = 100 * 1024 * 1024 * 1024;
    for log in [&legacy_log, &legacy_rotation] {
        File::create(log).unwrap().set_len(legacy_size).unwrap();
    }

    let responses = (0..20).map(|_| Output {
        status: ExitStatus::from_raw(0),
        stdout: format!("ActiveState=active\nJob=\nMainPID={}\n", std::process::id()).into_bytes(),
        stderr: Vec::new(),
    });
    let runner = Arc::new(HostedRunner::new(root.path(), responses));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    migrate(&ops).await.unwrap();
    let config = fs::read(&path).unwrap();
    let id = logging_id(&config).unwrap();
    let log = traffic_log_path(DOMAIN, id);
    assert!(
        String::from_utf8_lossy(&config)
            .contains(&format!("access_log {log} lpanel_traffic_{id};"))
    );
    let calls = runner.calls();
    assert!(
        calls
            .iter()
            .any(|call| call.program == "/usr/sbin/nginx" && call.args == ["-t"])
    );
    assert!(calls.iter().any(
        |call| call.program == "/usr/bin/systemctl" && call.args == ["reload", "nginx.service"]
    ));
    assert!(!runner.services.served_generations().is_empty());

    migrate(&ops).await.unwrap();
    assert_eq!(runner.calls().len(), calls.len());
    assert_eq!(fs::read(path).unwrap(), config);

    let records = std::str::from_utf8(FIXTURE).unwrap().replace(ID, id);
    fs::write(root.path().join(log.trim_start_matches('/')), records).unwrap();
    let dir = fs.durable_private_directory(Path::new(STORE)).unwrap();
    assert!(
        store::collect_site(
            &fs,
            &dir,
            id,
            DOMAIN,
            || datetime!(2026-12-01 01:00 UTC),
            &mut Some(None),
        )
        .unwrap()
    );
    let state = State::load(&fs, id).unwrap().unwrap();
    assert_eq!(
        json!(stats::report("2026-12", Some(&state)))["totals"]["hits"],
        4
    );
    for log in [legacy_log, legacy_rotation] {
        assert_eq!(fs::metadata(log).unwrap().len(), legacy_size);
    }
}

#[test]
fn report_admission_limits_each_client_and_releases_slots_for_retry() {
    let admission = ReportAdmission::new();
    let first_client = admission.try_acquire(Some(1)).unwrap();
    for _ in 0..4 {
        assert!(admission.try_acquire(Some(1)).is_err());
    }
    let other_client = admission.try_acquire(Some(2)).unwrap();
    let third_client = admission.try_acquire(Some(3)).unwrap();
    let admin = admission.try_acquire(None).unwrap();
    assert!(admission.try_acquire(Some(4)).is_err());
    assert!(admission.try_acquire(None).is_err());

    drop(first_client);
    drop(other_client);
    let _retry = admission.try_acquire(Some(1)).unwrap();
    let _previously_full = admission.try_acquire(Some(4)).unwrap();
    drop((third_client, admin));
}

#[test]
fn country_rankings_lookup_canonical_ips_when_geoip_is_available() {
    let mut state = State::default();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, ID.as_bytes());
    let now = datetime!(2026-12-02 01:00 UTC);
    let record = serde_json::from_str::<stats::Record<'_>>(
        r#"{"ip":"::ffff:192.0.2.10","at":"2026-12-01T00:00:00Z","method":"GET","uri":"/","status":"200","bytes":"20","referer":"-","agent":"Browser","content_type":"text/html"}"#,
    ).unwrap();
    record.add(
        &mut state.months,
        &key,
        "2025-12",
        now,
        |ip| {
            assert_eq!(ip.to_string(), "192.0.2.10");
            Some("US".to_owned())
        },
        true,
    );
    assert_eq!(
        json!(stats::report("2026-12", Some(&state)))["countries"],
        json!([{"label": "US", "count": 1}])
    );
}
