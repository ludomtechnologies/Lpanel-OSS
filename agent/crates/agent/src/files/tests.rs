use std::{
    fs::{self, File},
    io::{self, Cursor, Read, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
};

use flate2::{Compression, write::GzEncoder};
use lpanel_proto::validate::files::{Action, STAGING_PREFIX};
use serde_json::{Value, json};
use tar::{Builder, EntryType, Header};
use zip::{ZipWriter, write::SimpleFileOptions};

use super::{
    Work, execute_work, has_private_filesystem, private_filesystem_mount,
    tree::{self, MAX_ENTRIES, MAX_EXPANDED},
};

#[test]
fn account_mount_must_be_a_whole_local_filesystem_without_mount_aliases() {
    let home = tempfile::tempdir().unwrap();
    assert!(!has_private_filesystem(&File::open(home.path()).unwrap()).unwrap());
    let dedicated = "40 30 0:68 / /home/alice rw - tmpfs tmpfs rw";
    let subtree = "40 30 0:68 /users/alice /home/alice rw - tmpfs tmpfs rw";
    let alias = "41 30 0:68 / /srv/alias rw - tmpfs tmpfs rw";
    assert!(private_filesystem_mount(dedicated, 40, 0, 68));
    assert!(!private_filesystem_mount(subtree, 40, 0, 68));
    assert!(!private_filesystem_mount(dedicated, 22, 0, 68));
    assert!(!private_filesystem_mount(
        &format!("{dedicated}\n{alias}"),
        40,
        0,
        68
    ));
}

fn execute(path: &Path, action: Value, bytes: &[u8]) -> Result<Value, String> {
    let root = File::open(path).unwrap();
    let action = serde_json::from_value::<Action>(action).unwrap();
    let result = execute_work(&root, Work::Request(action), &mut Cursor::new(bytes))
        .map_err(|error| error.message)?;
    if let Some(pending) = result.cleanup {
        pending.cleanup(&root).map_err(|error| error.message)?;
    }
    Ok(result.value)
}

#[test]
fn browses_with_cursor_and_performs_file_and_directory_actions() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    for (action, bytes) in [
        (
            json!({"action": "create", "path": "photos", "directory": true}),
            &b""[..],
        ),
        (
            json!({"action": "create", "path": "photos/hello.txt", "directory": false}),
            &b""[..],
        ),
        (
            json!({"action": "upload", "path": "photos/binary", "size": 4}),
            &b"\x00\xff\x00\xff"[..],
        ),
        (
            json!({"action": "move", "path": "photos/hello.txt", "destination": "photos/renamed.txt"}),
            &b""[..],
        ),
        (
            json!({"action": "copy", "path": "photos", "destination": "backup"}),
            &b""[..],
        ),
        (
            json!({"action": "move", "path": "backup/binary", "destination": "binary"}),
            &b""[..],
        ),
        (json!({"action": "delete", "path": "photos"}), &b""[..]),
    ] {
        execute(root, action, bytes).unwrap();
    }
    assert!(!root.join("photos").exists());
    let binary = execute(root, json!({"action": "download", "path": "binary"}), b"").unwrap();
    assert_eq!(binary, json!({"data": "AP8A/w=="}));
    assert!(execute(root, json!({"action": "read_text", "path": "binary"}), b"").is_err());
    assert!(
        execute(
            root,
            json!({"action": "write_text", "path": "binary", "text": "would replace binary", "revision": "0".repeat(64)}),
            b""
        )
        .is_err()
    );
    let text = execute(
        root,
        json!({"action": "read_text", "path": "backup/renamed.txt"}),
        b"",
    )
    .unwrap();
    assert_eq!(text["text"], "");
    assert_eq!(
        fs::metadata(root.join("backup/renamed.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        execute(
            root,
            json!({"action": "upload", "path": "incomplete", "size": 5}),
            b"four"
        )
        .is_err()
    );
    assert!(!root.join("incomplete").exists());
    assert!(
        execute(
            root,
            json!({"action": "move", "path": "binary", "destination": "backup/renamed.txt"}),
            b""
        )
        .is_err()
    );

    for i in 0..270 {
        File::create(root.join(format!("item-{i:03}"))).unwrap();
    }
    let first = execute(root, json!({"action": "browse", "path": ""}), b"").unwrap();
    assert_eq!(first["entries"].as_array().unwrap().len(), 256);
    let second = execute(
        root,
        json!({"action": "browse", "path": "", "after": first["next"]}),
        b"",
    )
    .unwrap();
    assert_eq!(second["entries"].as_array().unwrap().len(), 16);
    assert!(second["next"].is_null());
}

#[test]
fn text_saves_require_the_revision_that_was_read() {
    const ISOLATED: &str = "LPANEL_TEST_TEXT_REVISION_ISOLATED";
    if std::env::var_os(ISOLATED).is_none() {
        // Other tests fork worker processes. A child between fork and exec
        // can inherit a writable descriptor and prevent a Linux read lease.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "files::tests::text_saves_require_the_revision_that_was_read",
            ])
            .env(ISOLATED, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    fs::write(root.join("draft"), "original").unwrap();
    let open = || execute(root, json!({"action": "read_text", "path": "draft"}), b"").unwrap();
    let save = |text, revision| {
        let action = serde_json::from_value(json!({
            "action": "write_text", "path": "draft", "text": text, "revision": revision,
        }))
        .unwrap();
        execute_work(
            &File::open(root).unwrap(),
            Work::Request(action),
            &mut io::empty(),
        )
    };

    let first = open();
    let second = open();
    assert_eq!(first, second);
    save("new text", &first["revision"]).unwrap();
    let conflict = save("old edit", &second["revision"]).err().unwrap();
    assert!(matches!(conflict.code, lpanel_proto::ErrorCode::Conflict));
    assert_eq!(fs::read_to_string(root.join("draft")).unwrap(), "new text");

    let latest = open();
    fs::write(root.join("replacement"), "new text").unwrap();
    fs::rename(root.join("replacement"), root.join("draft")).unwrap();
    let conflict = save("stale edit", &latest["revision"]).err().unwrap();
    assert!(matches!(conflict.code, lpanel_proto::ErrorCode::Conflict));
    assert_eq!(fs::read_to_string(root.join("draft")).unwrap(), "new text");

    let snapshot = open();
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .open(root.join("draft"))
        .unwrap();
    let conflict = save("panel edit", &snapshot["revision"]).err().unwrap();
    assert!(matches!(conflict.code, lpanel_proto::ErrorCode::Conflict));
    writer.write_all(b"site edit").unwrap();
    drop(writer);
    assert_eq!(fs::read_to_string(root.join("draft")).unwrap(), "site edit");

    save("reviewed replacement", &open()["revision"]).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("draft")).unwrap(),
        "reviewed replacement"
    );
    assert_clean(root);
}

#[test]
fn deletion_detaches_before_cleanup_and_retains_failed_cleanup_record() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let handle = File::open(root).unwrap();
    fs::create_dir(root.join("site")).unwrap();
    fs::write(root.join("site/original"), "original").unwrap();
    let pending = tree::detach(&handle, "site".into()).unwrap();
    let record = root.join(&pending.record);
    assert!(!root.join("site").exists());
    assert_eq!(
        fs::read_to_string(record.join("site/original")).unwrap(),
        "original"
    );
    let listing = execute(root, json!({"action": "browse", "path": ""}), b"").unwrap();
    assert_eq!(listing["entries"][0]["name"], pending.record);

    fs::create_dir(root.join("site")).unwrap();
    fs::write(root.join("site/original"), "new site").unwrap();
    // Force the cleanup budget to expire after unlinking entries in the
    // detached tree, as it could if an open directory gained new children.
    for i in 0..MAX_ENTRIES {
        File::create(record.join(format!("site/file-{i}"))).unwrap();
    }
    assert!(pending.cleanup(&handle).is_err());
    assert_eq!(
        fs::read_to_string(root.join("site/original")).unwrap(),
        "new site"
    );
    assert_eq!(fs::read_dir(record.join("site")).unwrap().count(), 1);
}

#[test]
fn cleanup_refuses_a_replacement_in_the_deletion_record() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let handle = File::open(root).unwrap();
    fs::write(root.join("draft"), "original").unwrap();
    let pending = tree::detach(&handle, "draft".into()).unwrap();
    let entry = root.join(&pending.record).join("draft");
    fs::rename(&entry, root.join("draft")).unwrap();
    fs::write(&entry, "replacement").unwrap();

    assert!(pending.cleanup(&handle).is_err());
    assert_eq!(fs::read_to_string(root.join("draft")).unwrap(), "original");
    assert_eq!(fs::read_to_string(entry).unwrap(), "replacement");
}

#[test]
fn refuses_symlinks_hardlinks_and_copy_publication_on_failure() {
    let sibling = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    fs::write(sibling.path().join("secret"), "outside").unwrap();
    symlink(sibling.path(), root.join("link")).unwrap();
    symlink(sibling.path().join("secret"), root.join("filelink")).unwrap();
    fs::hard_link(sibling.path().join("secret"), root.join("hardlink")).unwrap();
    for action in [
        json!({"action": "browse", "path": "link"}),
        json!({"action": "read_text", "path": "filelink"}),
        json!({"action": "download", "path": "hardlink"}),
        json!({"action": "chmod", "path": "hardlink", "mode": 0o755}),
        json!({"action": "create", "path": "link/new", "directory": false}),
        json!({"action": "move", "path": "link/secret", "destination": "x"}),
    ] {
        assert!(execute(root, action, b"").is_err());
    }
    fs::create_dir(root.join("mixed")).unwrap();
    fs::write(root.join("mixed/file"), "owned").unwrap();
    symlink(sibling.path(), root.join("mixed/link")).unwrap();
    assert!(
        execute(
            root,
            json!({"action": "copy", "path": "mixed", "destination": "copy"}),
            b""
        )
        .is_err()
    );
    assert!(!root.join("copy").exists());
    execute(root, json!({"action": "delete", "path": "mixed"}), b"").unwrap();
    execute(root, json!({"action": "delete", "path": "filelink"}), b"").unwrap();
    assert_eq!(
        fs::read_to_string(sibling.path().join("secret")).unwrap(),
        "outside"
    );
    assert!(!sibling.path().join("new").exists());
    assert_clean(root);
}

#[test]
fn archives_round_trip_both_formats_and_handle_empty_directories() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    fs::create_dir_all(root.join("files/empty")).unwrap();
    fs::write(root.join("files/hello.txt"), "hello").unwrap();
    fs::write(root.join("files/.hidden"), "keep").unwrap();
    let long_name = "a".repeat(180);
    fs::write(root.join("files").join(&long_name), "long name").unwrap();
    for format in ["zip", "tar_gz"] {
        let archive = format!("archive-{format}");
        let output = format!("output-{format}");
        execute(root, json!({"action": "compress", "path": "files", "destination": archive, "format": format}), b"").unwrap();
        execute(
            root,
            json!({"action": "extract", "path": archive, "destination": output, "format": format}),
            b"",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join(&output).join("files/hello.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            fs::read_to_string(root.join(&output).join("files/.hidden")).unwrap(),
            "keep"
        );
        assert!(root.join(&output).join("files/empty").is_dir());
        assert_eq!(
            fs::read_to_string(root.join(&output).join("files").join(&long_name)).unwrap(),
            "long name"
        );
    }
}

#[test]
fn hostile_archives_leave_no_extracted_files() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    for (index, name) in [
        "../outside",
        "/absolute",
        "web/../../outside",
        "C:\\outside",
    ]
    .iter()
    .enumerate()
    {
        let file = format!("slip-{index}.zip");
        let mut zip = ZipWriter::new(File::create(root.join(&file)).unwrap());
        zip.start_file(name.to_string(), SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"no").unwrap();
        zip.finish().unwrap();
        assert_bad_archive(root, &file, "zip");
    }

    let mut zip = ZipWriter::new(File::create(root.join("symlink.zip")).unwrap());
    zip.add_symlink("link", "../outside", SimpleFileOptions::default())
        .unwrap();
    zip.finish().unwrap();
    assert_bad_archive(root, "symlink.zip", "zip");

    let mut zip = ZipWriter::new(File::create(root.join("bomb.zip")).unwrap());
    zip.start_file(
        "large",
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    io::copy(&mut io::repeat(0).take(MAX_EXPANDED + 1), &mut zip).unwrap();
    zip.finish().unwrap();
    assert_bad_archive(root, "bomb.zip", "zip");

    let mut zip = ZipWriter::new(File::create(root.join("many.zip")).unwrap());
    for i in 0..=MAX_ENTRIES {
        zip.add_directory(format!("{i}/"), SimpleFileOptions::default())
            .unwrap();
    }
    zip.finish().unwrap();
    assert_bad_archive(root, "many.zip", "zip");

    for (file, name, kind, size) in [
        ("slip.tgz", "../outside", EntryType::Regular, 0),
        ("link.tgz", "unsafe", EntryType::Link, 0),
        ("bomb.tgz", "large", EntryType::Regular, MAX_EXPANDED + 1),
    ] {
        let mut tar = Builder::new(GzEncoder::new(
            File::create(root.join(file)).unwrap(),
            Compression::fast(),
        ));
        let mut header = Header::new_ustar();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(size);
        header.set_entry_type(kind);
        header.set_cksum();
        tar.append(&header, io::repeat(0).take(size)).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        assert_bad_archive(root, file, "tar_gz");
    }

    let mut tar = Builder::new(GzEncoder::new(
        File::create(root.join("long-slip.tgz")).unwrap(),
        Compression::fast(),
    ));
    let mut header = Header::new_gnu();
    header.set_path("././@LongLink").unwrap();
    header.set_entry_type(EntryType::GNULongName);
    let unsafe_name = b"../outside\0";
    header.set_size(unsafe_name.len() as u64);
    header.set_cksum();
    tar.append(&header, &unsafe_name[..]).unwrap();
    header.set_entry_type(EntryType::Regular);
    header.set_size(0);
    tar.append_data(&mut header, "safe-name", io::empty())
        .unwrap();
    tar.into_inner().unwrap().finish().unwrap();
    assert_bad_archive(root, "long-slip.tgz", "tar_gz");
}

fn assert_bad_archive(root: &Path, archive: &str, format: &str) {
    let result = execute(
        root,
        json!({"action": "extract", "path": archive, "destination": "extracted", "format": format}),
        b"",
    );
    assert!(result.is_err(), "{archive}: {result:?}");
    assert!(!root.join("extracted").exists());
    assert_clean(root);
}

fn assert_clean(root: &Path) {
    assert!(fs::read_dir(root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
    }));
}

#[test]
fn wordpress_file_copy_omits_site_credentials_and_refuses_links() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let source_path = source.path();
    let target_path = target.path();
    fs::create_dir_all(source_path.join("wp-content/mu-plugins")).unwrap();
    fs::write(source_path.join("wp-config.php"), b"secret config").unwrap();
    fs::write(source_path.join("index.php"), b"site content").unwrap();
    fs::write(
        source_path.join("wp-content/mu-plugins/lpanel-admin-login.php"),
        b"login helper",
    )
    .unwrap();
    let source = File::open(source_path).unwrap();
    tree::copy_wordpress(&source, &File::open(target_path).unwrap()).unwrap();
    assert_eq!(
        fs::read(target_path.join("index.php")).unwrap(),
        b"site content"
    );
    assert!(!target_path.join("wp-config.php").exists());
    assert!(
        !target_path
            .join("wp-content/mu-plugins/lpanel-admin-login.php")
            .exists()
    );

    std::os::unix::fs::symlink("/etc/passwd", source_path.join("escape")).unwrap();
    let target = tempfile::tempdir().unwrap();
    assert!(tree::copy_wordpress(&source, &File::open(target.path()).unwrap()).is_err());
    assert!(!target.path().join("escape").exists());
}

#[test]
fn wordpress_snapshot_handles_more_entries_than_a_file_manager_copy() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    for index in 0..=tree::MAX_ENTRIES {
        File::create(source.path().join(index.to_string())).unwrap();
    }
    let source = File::open(source.path()).unwrap();
    let fingerprint = tree::fingerprint_wordpress(&source).unwrap();
    tree::copy_wordpress(&source, &File::open(target.path()).unwrap()).unwrap();
    assert_eq!(
        fs::read_dir(target.path()).unwrap().count(),
        tree::MAX_ENTRIES + 1
    );
    assert_eq!(
        tree::fingerprint_wordpress(&source).unwrap().as_ref(),
        fingerprint.as_ref()
    );
}
