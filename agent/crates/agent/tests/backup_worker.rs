use std::{
    fs::{self, File},
    io::Seek,
    os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink},
    path::Path,
    process::{Command, Stdio},
};

use nix::unistd::{Gid, Uid, chown, getegid, geteuid};

#[test]
fn backup_workers_restore_only_archived_paths_using_inherited_directories() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let live = root.path().join("live");
    let stage = root.path().join("stage");
    let (uid, gid) = if geteuid().is_root() {
        (Uid::from_raw(65534), Gid::from_raw(65534))
    } else {
        (geteuid(), getegid())
    };
    for dir in [&source, &live, &stage] {
        fs::create_dir(dir).unwrap();
        if geteuid().is_root() {
            chown(dir, Some(uid), Some(gid)).unwrap();
        }
    }
    let page = source.join("index.txt");
    fs::write(&page, b"archived version").unwrap();
    if geteuid().is_root() {
        chown(&page, Some(uid), Some(gid)).unwrap();
    }

    // The checkout and Cargo target may be under /root. Put the executable
    // in a traversable directory without exposing any of the fixture data.
    let binary_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(binary_dir.path(), fs::Permissions::from_mode(0o711)).unwrap();
    let executable = binary_dir.path().join("lpanel-agent");
    let built = env!("CARGO_BIN_EXE_lpanel-agent");
    if fs::hard_link(built, &executable).is_err() {
        fs::copy(built, &executable).unwrap();
    }

    let worker = || {
        if geteuid().is_root() {
            let mut privilege = Command::new("/usr/bin/setpriv");
            privilege
                .args([format!("--reuid={uid}"), format!("--regid={gid}")])
                .args(["--clear-groups", "--no-new-privs", "--"])
                .arg(&executable);
            privilege
        } else {
            Command::new(&executable)
        }
    };
    let run = |args: &[&str], input: File, output: File| {
        let result = worker()
            .arg("backup-worker")
            .args(args)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    let open_dir = |path: &Path| File::open(path).unwrap();
    let mut archive = tempfile::tempfile().unwrap();
    run(
        &["save-files"],
        open_dir(&source),
        archive.try_clone().unwrap(),
    );
    archive.rewind().unwrap();
    run(&["prepare-files", "100"], archive, open_dir(&stage));
    fs::write(live.join("concurrent.txt"), b"new upload").unwrap();
    run(&["publish-files"], open_dir(&live), open_dir(&stage));
    assert_eq!(
        fs::read(live.join("index.txt")).unwrap(),
        b"archived version"
    );
    assert_eq!(
        fs::read(live.join("concurrent.txt")).unwrap(),
        b"new upload"
    );

    let link = source.join("current");
    symlink(&page, &link).unwrap();
    let copy = root.path().join("copy");
    fs::create_dir(&copy).unwrap();
    if geteuid().is_root() {
        lchown(&link, Some(uid.as_raw()), Some(gid.as_raw())).unwrap();
        chown(&copy, Some(uid), Some(gid)).unwrap();
    }
    let mut archive = tempfile::tempfile().unwrap();
    run(
        &["save-site-copy-files"],
        open_dir(&source),
        archive.try_clone().unwrap(),
    );
    archive.rewind().unwrap();
    run(&["prepare-files", "100"], archive, open_dir(&stage));
    run(&["publish-files"], open_dir(&live), open_dir(&stage));
    assert_eq!(
        fs::read_link(live.join("current")).unwrap(),
        Path::new("index.txt")
    );
    assert_eq!(fs::read(live.join("current")).unwrap(), b"archived version");

    let result = worker()
        .args(["backup-worker", "copy-site", "16"])
        .current_dir(&copy)
        .stdin(Stdio::from(open_dir(&source)))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, 16_u64.to_le_bytes());
    assert_eq!(
        fs::read_link(copy.join("current")).unwrap(),
        Path::new("index.txt")
    );
    assert_eq!(fs::read(copy.join("current")).unwrap(), b"archived version");

    let sync = || {
        worker()
            .args(["backup-worker", "sync-site-copy", "application"])
            .stdin(Stdio::from(open_dir(&copy)))
            .output()
            .unwrap()
    };
    let synced = sync();
    assert!(
        synced.status.success(),
        "{}",
        String::from_utf8_lossy(&synced.stderr)
    );
    symlink(&page, copy.join("outside")).unwrap();
    assert!(!sync().status.success());
    fs::remove_file(copy.join("outside")).unwrap();

    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o711)).unwrap();
    let request = root.path().join("site-copy-input");
    fs::write(
        &request,
        serde_json::to_vec(&serde_json::json!({
            "destination": "example.com",
            "mode": "push", "parts": "database", "request_id": "a".repeat(32),
            "databases": [{"source": "alice_stage", "source_user": "alice_stage",
                "live": "alice_live", "live_user": "alice_live",
                "destination": "alice_next", "engine": "mariadb"}],
            "origin": "example.com", "scheme": "https", "password": "new-database-password"
        }))
        .unwrap(),
    )
    .unwrap();
    if geteuid().is_root() {
        chown(&request, None, Some(gid)).unwrap();
    }
    fs::set_permissions(&request, fs::Permissions::from_mode(0o440)).unwrap();

    let outside = source.join("wp-config.php");
    let original = "<?php\ndefine('DB_NAME', 'alice_live');\ndefine('DB_USER', 'alice_live');\ndefine('DB_PASSWORD', 'live-database-password');\ndefine('DB_HOST', 'localhost');\nrequire_once __DIR__ . '/wp-settings.php';\n";
    fs::write(&outside, original).unwrap();
    if geteuid().is_root() {
        chown(&outside, Some(uid), Some(gid)).unwrap();
    }
    let live_config = live.join("wp-config.php");
    symlink(&outside, &live_config).unwrap();
    let rewrite = || {
        worker()
            .args(["backup-worker", "rewrite-site-config"])
            .current_dir(&copy)
            .stdin(Stdio::from(open_dir(&live)))
            .output()
            .unwrap()
    };
    let failed = rewrite();
    assert!(failed.status.success());
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert!(report["error"].as_str().unwrap().contains("wp-config.php"));
    assert!(!copy.join("wp-config.php").exists());

    fs::remove_file(&live_config).unwrap();
    fs::copy(&outside, &live_config).unwrap();
    if geteuid().is_root() {
        chown(&live_config, Some(uid), Some(gid)).unwrap();
    }
    let rewritten = rewrite();
    assert!(
        rewritten.status.success(),
        "{}",
        String::from_utf8_lossy(&rewritten.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&rewritten.stdout).unwrap();
    assert!(report["error"].is_null());
    assert_eq!(report["apps"][0]["format"], "wordpress");
    assert_eq!(report["apps"][0]["database"], "alice_next");
    let config = copy.join("wp-config.php");
    let metadata = fs::metadata(&config).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o777),
        (uid.as_raw(), gid.as_raw(), 0o600)
    );
    let contents = fs::read_to_string(config).unwrap();
    assert!(contents.contains("alice_next") && contents.contains("new-database-password"));
    assert!(!contents.contains("live-database-password"));
    assert_eq!(fs::read_to_string(live_config).unwrap(), original);
    assert_eq!(fs::read_to_string(outside).unwrap(), original);
}
