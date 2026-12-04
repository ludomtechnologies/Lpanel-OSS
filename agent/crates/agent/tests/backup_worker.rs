use std::{
    fs::{self, File},
    io::Seek,
    os::unix::fs::PermissionsExt,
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

    let run = |args: &[&str], input: File, output: File| {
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
        let result = command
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
}
