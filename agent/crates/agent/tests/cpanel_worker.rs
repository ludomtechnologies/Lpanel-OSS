use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    process::{Command, Stdio},
};

use nix::unistd::{Gid, Uid, chown, getegid, geteuid};

#[test]
fn cpanel_mail_worker_uses_account_ids_and_a_private_workspace() {
    if !geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let foreign = root.path().join("foreign");
    let owner = Uid::from_raw(21001);
    let group = Gid::from_raw(21002);
    fs::create_dir(&workspace).unwrap();
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
    chown(&workspace, Some(owner), Some(group)).unwrap();
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("message"), "existing mail").unwrap();

    let source = tempfile::tempfile().unwrap();
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        &source,
        flate2::Compression::default(),
    ));
    let message = b"Subject: migrated\n\nfixture message";
    let mut header = tar::Header::new_gnu();
    header.set_size(message.len() as u64);
    header.set_mode(0o600);
    tar.append_data(
        &mut header,
        "cpmove-legacy/homedir/mail/example.test/user/.Sent/cur/message",
        &message[..],
    )
    .unwrap();
    tar.into_inner().unwrap().finish().unwrap();

    let id = "1".repeat(32);
    let digest = "a".repeat(64);
    let targets = serde_json::json!([{"local": "user", "id": id, "quota_mb": 1}]).to_string();
    let ids = serde_json::json!([id]).to_string();
    let run = |action, directory: &Path, gid: Gid, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_lpanel-agent"))
            .env_clear()
            .args([
                "backup-worker",
                action,
                &owner.to_string(),
                &gid.to_string(),
            ])
            .args(args)
            .stdin(Stdio::from(source.try_clone().unwrap()))
            .stdout(Stdio::from(File::open(directory).unwrap()))
            .output()
            .unwrap()
    };
    let copy = ["example.test", &digest, &targets, "10"];
    assert!(
        !run("copy-cpanel-mail", &workspace, Gid::from_raw(21003), &copy)
            .status
            .success()
    );
    assert!(
        !run("copy-cpanel-mail", &foreign, group, &copy)
            .status
            .success()
    );
    let assert_ok = |result: std::process::Output| {
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    assert_ok(run("copy-cpanel-mail", &workspace, group, &copy));
    assert_ok(run(
        "publish-cpanel-mail",
        &workspace,
        group,
        &[&ids, &digest],
    ));
    let stored = fs::read_dir(workspace.join(&id).join("Maildir/.Sent/cur"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let meta = stored.metadata().unwrap();
    assert_eq!((meta.uid(), meta.gid()), (owner.as_raw(), group.as_raw()));
    assert_eq!(fs::read(stored.path()).unwrap(), message);
    assert_ok(run("clean-cpanel-mail", &workspace, group, &[&ids, "10"]));
    assert!(fs::read_dir(&workspace).unwrap().next().is_none());
    assert_eq!(fs::read(foreign.join("message")).unwrap(), b"existing mail");
}

#[test]
fn cpanel_worker_publishes_as_account_and_preserves_foreign_and_existing_files() {
    let root = tempfile::tempdir().unwrap();
    let live = root.path().join("live");
    let stage = root.path().join("stage");
    let other = root.path().join("other");
    let web = live.join("web");
    let (uid, gid) = if geteuid().is_root() {
        (Uid::from_raw(65534), Gid::from_raw(65534))
    } else {
        (geteuid(), getegid())
    };
    for dir in [&live, &web, &stage, &other] {
        fs::create_dir(dir).unwrap();
        if geteuid().is_root() {
            chown(dir, Some(uid), Some(gid)).unwrap();
        }
    }
    let binary_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(binary_dir.path(), fs::Permissions::from_mode(0o711)).unwrap();
    let executable = binary_dir.path().join("lpanel-agent");
    let built = env!("CARGO_BIN_EXE_lpanel-agent");
    if fs::hard_link(built, &executable).is_err() {
        fs::copy(built, &executable).unwrap();
    }
    let run = |args: &[&str], input: File| {
        let mut command = if geteuid().is_root() {
            let mut privilege = Command::new("/usr/bin/setpriv");
            privilege
                .args([format!("--reuid={uid}"), format!("--regid={gid}")])
                .args(["--clear-groups", "--no-new-privs", "--"])
                .arg(&executable);
            privilege
        } else {
            Command::new(&executable)
        };
        command
            .env_clear()
            .arg("backup-worker")
            .args(args)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(File::open(&stage).unwrap()))
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    };
    let archive = tempfile::tempfile().unwrap();
    let encoder = flate2::write::GzEncoder::new(&archive, flate2::Compression::default());
    let mut tar = tar::Builder::new(encoder);
    for (path, data, mode) in [
        ("cp/legacy", "DNS=migration.example.test\n", 0o644),
        (
            "userdata/nested.example.test",
            "documentroot: /home/legacy/public_html/private/nested\n",
            0o644,
        ),
        ("homedir/public_html/index.php", "source", 0o4755),
        ("homedir/public_html/token.txt", "token", 0o4600),
        ("homedir/public_html/private/index.txt", "secret", 0o644),
        (
            "homedir/public_html/private/nested/index.txt",
            "nested",
            0o644,
        ),
        ("homedir/notes.txt", "private", 0o600),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        tar.append_data(
            &mut header,
            format!("cpmove-legacy/{path}"),
            data.as_bytes(),
        )
        .unwrap();
    }
    // Directory headers can occur after their children.
    let mut private = tar::Header::new_gnu();
    private.set_entry_type(tar::EntryType::Directory);
    private.set_size(0);
    private.set_mode(0o2700);
    tar.append_data(
        &mut private,
        "cpmove-legacy/homedir/public_html/private",
        &[][..],
    )
    .unwrap();
    for (path, link) in [
        ("inside.php", "index.php"),
        ("outside.php", "/home/other/secret"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o777);
        header.set_entry_type(tar::EntryType::Symlink);
        tar.append_link(
            &mut header,
            format!("cpmove-legacy/homedir/public_html/{path}"),
            link,
        )
        .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    let assert_ok = |result: std::process::Output| {
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    assert_ok(run(
        &["prepare-cpanel", "100", "10"],
        archive.try_clone().unwrap(),
    ));

    let destination = web.join("migration.example.test");
    fs::write(other.join("secret"), b"foreign data").unwrap();
    symlink(&other, &destination).unwrap();
    assert!(
        !run(&["publish-cpanel", "10"], File::open(&live).unwrap())
            .status
            .success()
    );
    assert_eq!(fs::read(other.join("secret")).unwrap(), b"foreign data");
    assert!(!other.join("public_html").exists());
    fs::remove_file(&destination).unwrap();
    assert_ok(run(&["check-cpanel", "10"], File::open(&live).unwrap()));
    assert!(!destination.exists());
    assert_ok(run(&["publish-cpanel", "10"], File::open(&live).unwrap()));
    let docroot = destination.join("public_html");
    assert_eq!(fs::read(docroot.join("inside.php")).unwrap(), b"source");
    assert_eq!(
        fs::read_link(docroot.join("inside.php")).unwrap(),
        Path::new("index.php")
    );
    assert!(!docroot.join("outside.php").is_symlink());
    assert_eq!(
        fs::metadata(docroot.join("index.php")).unwrap().uid(),
        uid.as_raw()
    );
    assert_eq!(
        fs::metadata(docroot.join("index.php")).unwrap().mode() & 0o7777,
        0o755
    );
    assert_eq!(
        fs::metadata(live.join("cpanel-home")).unwrap().mode() & 0o777,
        0o700
    );
    for (path, mode) in [
        (docroot.join("token.txt"), 0o600),
        (docroot.join("private"), 0o700),
        (web.join("nested.example.test/public_html"), 0o700),
    ] {
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, mode);
    }

    assert_ok(run(&["prepare-cpanel", "100", "10"], archive));
    assert_ok(run(&["publish-cpanel", "10"], File::open(&live).unwrap()));
    let token = docroot.join("token.txt");
    fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !run(&["check-cpanel", "10"], File::open(&live).unwrap())
            .status
            .success()
    );
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(docroot.join("private"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !run(&["publish-cpanel", "10"], File::open(&live).unwrap())
            .status
            .success()
    );
    fs::set_permissions(docroot.join("private"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(docroot.join("index.php"), b"live edits").unwrap();
    assert!(
        !run(&["publish-cpanel", "10"], File::open(&live).unwrap())
            .status
            .success()
    );
    assert_eq!(fs::read(docroot.join("index.php")).unwrap(), b"live edits");
}
