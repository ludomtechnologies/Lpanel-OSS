use std::{
    fs,
    io::{Cursor, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use nix::unistd::geteuid;
use rustix::{
    fs::{XattrFlags, getxattr, setxattr},
    mount::{MountFlags, UnmountFlags, mount, unmount},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::Command,
    time::{sleep, timeout},
};
use zip::{ZipWriter, write::SimpleFileOptions};

const OWNER: u32 = 54321;
const OTHER: u32 = 54322;
const ACCESS_ACL: &str = "system.posix_acl_access";

fn account(root: &Path, user: &str, uid: u32) {
    let path = root.join(format!("home/{user}"));
    fs::create_dir(&path).unwrap();
    chown(&path, Some(uid), Some(uid)).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o711)).unwrap();
    let record = root.join(format!("var/lib/lpanel-agent/accounts/{user}.json"));
    fs::write(
        &record,
        json!({"disk_mb": null, "state": {
            "phase": "ready", "owner": {"uid": uid, "gid": uid},
            "suspended": false, "quota_enforced": false,
        }})
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(record, fs::Permissions::from_mode(0o600)).unwrap();
}

async fn start(socket: &Path, action: Value) -> (BufReader<UnixStream>, Value) {
    start_for(socket, "alice", action).await
}

async fn start_for(socket: &Path, user: &str, action: Value) -> (BufReader<UnixStream>, Value) {
    let mut connection = BufReader::new(UnixStream::connect(socket).await.unwrap());
    let op = if matches!(action["action"].as_str(), Some("upload" | "dav_put")) {
        "files.upload"
    } else {
        "files.manage"
    };
    let mut params = action.as_object().unwrap().clone();
    params.insert("user".into(), json!(user));
    let frame = format!("{}\n", json!({"id": "file-id", "op": op, "params": params}));
    connection.write_all(frame.as_bytes()).await.unwrap();
    let reply = response(&mut connection).await;
    (connection, reply)
}

#[tokio::test]
async fn webdav_worker_confines_each_login_and_preserves_account_ownership() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let root = dir.path();
    let socket = root.join("agent.sock");
    let mut server = spawn_agent(root, &socket, &[("alice", OWNER), ("bob", OTHER)]).await;
    let home = root.join("home/alice");
    let share = home.join(".lpanel-webdav-share");
    let other = home.join(".lpanel-webdav-other");
    let scoped = |mut action: Value, name: &str, read_only: bool| {
        action["webdav"] = json!({"name": name, "read_only": read_only});
        action
    };
    for name in ["share", "other"] {
        let reply = operation(
            &socket,
            scoped(json!({"action":"dav_provision"}), name, false),
            b"\x01\x01",
        )
        .await;
        assert_eq!(reply["ok"], true, "{reply}");
    }
    let attributes = fs::metadata(&share).unwrap();
    assert_eq!(
        (
            attributes.uid(),
            attributes.gid(),
            attributes.mode() & 0o7777
        ),
        (OWNER, OWNER, 0o700)
    );

    let put = |path, create_only| json!({"action":"dav_put", "path":path, "size":3, "create_only":create_only});
    let written = operation(
        &socket,
        scoped(put("file", false), "share", false),
        b"\x01abc\x01",
    )
    .await;
    assert_eq!(written["result"]["created"], true, "{written}");
    assert_eq!(fs::metadata(share.join("file")).unwrap().uid(), OWNER);
    let exists = operation(
        &socket,
        scoped(put("file", true), "share", false),
        b"\x01def\x01",
    )
    .await;
    assert_eq!(exists["error"]["code"], "conflict", "{exists}");
    assert_eq!(fs::read(share.join("file")).unwrap(), b"abc");
    let replaced = operation(
        &socket,
        scoped(put("file", false), "share", false),
        b"\x01def\x01",
    )
    .await;
    assert_eq!(replaced["result"]["created"], false, "{replaced}");
    let forbidden = operation(
        &socket,
        scoped(put("file", false), "share", true),
        b"\x01abc\x01",
    )
    .await;
    assert_eq!(forbidden["error"]["code"], "validation", "{forbidden}");

    let original = other.join("original");
    fs::write(&original, b"private").unwrap();
    chown(&original, Some(OWNER), Some(OWNER)).unwrap();
    symlink(&other, share.join("link")).unwrap();
    fs::hard_link(&original, share.join("hard")).unwrap();
    let recovery = share.join("lpanel-file-recovery-example");
    fs::create_dir(&recovery).unwrap();
    chown(&recovery, Some(OWNER), Some(OWNER)).unwrap();
    let listing = operation(
        &socket,
        scoped(json!({"action":"dav_browse", "path":""}), "share", true),
        b"\x01\x01",
    )
    .await;
    let entries = listing["result"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{listing}");
    assert_eq!(entries[0]["name"], "file");
    assert!(entries[0]["modified"].is_i64());
    for path in [
        "../.lpanel-webdav-other/original",
        "link/original",
        "hard",
        "lpanel-file-recovery-example/file",
    ] {
        let reply = operation(
            &socket,
            scoped(json!({"action":"download", "path":path}), "share", true),
            b"\x01\x01",
        )
        .await;
        assert_eq!(reply["ok"], false, "{reply}");
        let reply = operation(
            &socket,
            scoped(put(path, false), "share", false),
            b"\x01abc\x01",
        )
        .await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
    for destination in ["link/escape", "../.lpanel-webdav-other/escape"] {
        let reply = operation(
            &socket,
            scoped(
                json!({"action":"dav_transfer", "path":"file", "destination":destination,
                         "copy":false, "shallow":false, "overwrite":true}),
                "share",
                false,
            ),
            b"\x01\x01",
        )
        .await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
    let read = operation(
        &socket,
        scoped(json!({"action":"download", "path":"file"}), "share", true),
        b"\x01\x01",
    )
    .await;
    assert_eq!(read["result"]["data"], "ZGVm", "{read}");
    assert_eq!(fs::read(&original).unwrap(), b"private");
    assert!(!other.join("escape").exists());
    for (action, read_only) in [
        (json!({"action":"delete", "path":"file"}), true),
        (
            json!({"action":"chmod", "path":"file", "mode":0o600}),
            false,
        ),
        (json!({"action":"delete", "path":""}), false),
    ] {
        let reply = operation(&socket, scoped(action, "share", read_only), b"\x01\x01").await;
        assert_eq!(reply["error"]["code"], "validation", "{reply}");
    }
    let copied = operation(
        &socket,
        scoped(
            json!({"action":"dav_transfer", "path":"file", "destination":"copy", "copy":true,
                   "shallow":false, "overwrite":false}),
            "share",
            false,
        ),
        b"\x01\x01",
    )
    .await;
    assert_eq!(copied["result"]["created"], true, "{copied}");
    assert_eq!(fs::read(share.join("copy")).unwrap(), b"def");
    assert_eq!(fs::metadata(share.join("copy")).unwrap().uid(), OWNER);
    for folder in ["source", "target"] {
        let created = operation(
            &socket,
            scoped(
                json!({"action":"create", "path":folder, "directory":true}),
                "share",
                false,
            ),
            b"\x01\x01",
        )
        .await;
        assert_eq!(created["ok"], true, "{created}");
    }
    for (path, body) in [
        ("source/replacement", b"\x01new\x01"),
        ("target/original", b"\x01old\x01"),
    ] {
        let written = operation(&socket, scoped(put(path, false), "share", false), body).await;
        assert_eq!(written["ok"], true, "{written}");
    }
    let copied = operation(
        &socket,
        scoped(
            json!({"action":"dav_transfer", "path":"source", "destination":"target",
                   "copy":true, "shallow":false, "overwrite":true}),
            "share",
            false,
        ),
        b"\x01\x01",
    )
    .await;
    assert_eq!(copied["result"]["created"], false, "{copied}");
    assert_eq!(fs::read(share.join("source/replacement")).unwrap(), b"new");
    assert_eq!(fs::read(share.join("target/replacement")).unwrap(), b"new");
    assert!(!share.join("target/original").exists());
    let written = operation(
        &socket,
        scoped(put("target/original", false), "share", false),
        b"\x01old\x01",
    )
    .await;
    assert_eq!(written["ok"], true, "{written}");
    // A same-directory MOVE may rename a collection without writing inside it.
    fs::set_permissions(share.join("source"), fs::Permissions::from_mode(0o555)).unwrap();
    for overwrite in [false, true] {
        let moved = operation(
            &socket,
            scoped(
                json!({"action":"dav_transfer", "path":"source", "destination":"target",
                       "copy":false, "shallow":false, "overwrite":overwrite}),
                "share",
                false,
            ),
            b"\x01\x01",
        )
        .await;
        if overwrite {
            assert_eq!(moved["result"]["created"], false, "{moved}");
            assert!(!share.join("source").exists());
            assert!(!share.join("target/original").exists());
            assert_eq!(fs::read(share.join("target/replacement")).unwrap(), b"new");
        } else {
            assert_eq!(moved["error"]["code"], "conflict", "{moved}");
            assert_eq!(fs::read(share.join("target/original")).unwrap(), b"old");
            assert_eq!(fs::read(share.join("source/replacement")).unwrap(), b"new");
        }
    }
    let deleted = operation(
        &socket,
        scoped(json!({"action":"delete", "path":"copy"}), "share", false),
        b"\x01\x01",
    )
    .await;
    assert_eq!(deleted["ok"], true, "{deleted}");
    assert!(!share.join("copy").exists());
    symlink(&other, home.join(".lpanel-webdav-fake")).unwrap();
    let spoofed = operation(
        &socket,
        scoped(json!({"action":"stat", "path":""}), "fake", true),
        b"\x01\x01",
    )
    .await;
    assert_eq!(spoofed["ok"], false, "{spoofed}");
    server.kill().await.unwrap();
}

#[tokio::test]
async fn file_drain_waits_for_an_activated_rpc_to_release_the_account_lock() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let root = dir.path();
    let socket = root.join("agent.sock");
    let mut server = spawn_agent(root, &socket, &[("alice", OWNER), ("bob", OTHER)]).await;
    let share = root.join("home/alice/.lpanel-webdav-share");
    let provisioned = operation(
        &socket,
        json!({"action": "dav_provision", "webdav": {"name": "share", "read_only": false}}),
        b"\x01\x01",
    )
    .await;
    assert_eq!(provisioned["ok"], true, "{provisioned}");
    let (mut upload, ready) = start(
        &socket,
        json!({
            "action": "dav_put", "path": "file", "size": 3, "create_only": false,
            "webdav": {"name": "share", "read_only": false}
        }),
    )
    .await;
    assert_eq!(ready["result"], json!({"ready": true}));
    upload.write_all(b"\x01new").await.unwrap();

    let mut drain = BufReader::new(UnixStream::connect(&socket).await.unwrap());
    drain
        .write_all(b"{\"id\":\"drain\",\"op\":\"files.drain\",\"params\":{\"user\":\"alice\"}}\n")
        .await
        .unwrap();
    let mut frame = String::new();
    assert!(
        timeout(Duration::from_millis(100), drain.read_line(&mut frame))
            .await
            .is_err()
    );
    upload.write_all(b"\x01").await.unwrap();
    upload.shutdown().await.unwrap();
    drop(upload);
    assert_eq!(
        response(&mut drain).await["result"],
        json!({"drained": true})
    );
    assert_eq!(fs::read(share.join("file")).unwrap(), b"new");
    server.kill().await.unwrap();
}

async fn response(connection: &mut BufReader<UnixStream>) -> Value {
    let mut frame = String::new();
    timeout(Duration::from_secs(10), connection.read_line(&mut frame))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&frame).unwrap_or_else(|error| panic!("{error}: {frame:?}"))
}

async fn operation(socket: &Path, action: Value, transfer: &[u8]) -> Value {
    let (mut connection, ready) = start(socket, action).await;
    if ready["ok"] == false {
        return ready;
    }
    assert_eq!(ready["result"], json!({"ready": true}));
    for chunk in transfer.chunks(2) {
        connection.write_all(chunk).await.unwrap();
    }
    connection.shutdown().await.unwrap();
    response(&mut connection).await
}

async fn spawn_agent(root: &Path, socket: &Path, users: &[(&str, u32)]) -> tokio::process::Child {
    fs::create_dir_all(root.join("home")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/lib/lpanel-agent/accounts")).unwrap();
    let mut passwd = String::new();
    let mut group = String::new();
    let mut shadow_entries = String::new();
    for &(user, uid) in users {
        account(root, user, uid);
        passwd.push_str(&format!(
            "{user}:x:{uid}:{uid}:Lpanel hosting account:/home/{user}:/usr/sbin/nologin\n"
        ));
        group.push_str(&format!("{user}:x:{uid}:\n"));
        shadow_entries.push_str(&format!("{user}:!:20000:0:99999:7:::\n"));
    }
    fs::write(root.join("etc/passwd"), passwd).unwrap();
    fs::write(root.join("etc/group"), group).unwrap();
    let shadow = root.join("etc/shadow");
    fs::write(&shadow, shadow_entries).unwrap();
    fs::set_permissions(shadow, fs::Permissions::from_mode(0o600)).unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_lpanel-agent"))
        .env("LPANEL_ROOT", root)
        .env("LPANEL_AGENT_SOCKET", socket)
        .env("LPANEL_ALLOWED_USER", "root")
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !socket.exists() {
            assert!(server.try_wait().unwrap().is_none());
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    server
}

#[tokio::test]
async fn disk_usage_runs_as_the_account_and_caches_by_home_identity() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let root = dir.path();
    let socket = root.join("agent.sock");
    let mut server = spawn_agent(root, &socket, &[("alice", OWNER), ("bob", OTHER)]).await;
    let home = root.join("home/alice");
    let foreign = root.join("home/bob/private");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("bob-secret"), b"foreign").unwrap();
    symlink(&foreign, home.join("outside")).unwrap();
    let unreadable = home.join("root-only");
    fs::create_dir(&unreadable).unwrap();
    fs::write(unreadable.join("root-secret"), b"inaccessible").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(home.join("web")).unwrap();

    async fn measure(socket: &Path, params: Value) -> Value {
        let mut stream = BufReader::new(UnixStream::connect(socket).await.unwrap());
        let frame = json!({"id": "usage", "op": "account.disk_usage", "params": params});
        stream
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        response(&mut stream).await
    }

    let request = json!({"user": "alice"});
    let first = measure(&socket, request.clone()).await;
    assert_eq!(first["ok"], true, "{first}");
    assert_eq!(first["result"]["scan"]["complete"], false);
    assert_eq!(first["result"]["scan"]["total"]["inodes"], 4);
    assert!(!first.to_string().contains("root-secret"));
    assert!(!first.to_string().contains("bob-secret"));
    fs::write(home.join("new"), b"new file").unwrap();
    assert_eq!(measure(&socket, request.clone()).await, first);
    let bob = measure(&socket, json!({"user": "bob"})).await;
    assert_eq!(bob["result"]["scan"]["total"]["inodes"], 3);
    assert_eq!(bob["result"]["scan"]["complete"], true);
    assert_eq!(
        measure(&socket, json!({"user": "alice", "path": "../bob"})).await["error"]["code"],
        "validation"
    );

    fs::rename(&home, root.join("home/oldalice")).unwrap();
    fs::create_dir(&home).unwrap();
    chown(&home, Some(OWNER), Some(OWNER)).unwrap();
    let replacement = measure(&socket, request).await;
    assert_eq!(replacement["result"]["scan"]["total"]["inodes"], 1);
    server.kill().await.unwrap();
}

#[tokio::test]
async fn agent_activates_only_complete_transfers_and_uses_account_credentials() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let root = dir.path();
    let socket = root.join("agent.sock");
    let mut server = spawn_agent(root, &socket, &[("alice", OWNER), ("bob", OTHER)]).await;

    let bob = root.join("home/bob/secret");
    fs::write(&bob, b"other account").unwrap();
    chown(&bob, Some(OTHER), Some(OTHER)).unwrap();
    let home = root.join("home/alice");
    symlink(root.join("home/bob"), home.join("other")).unwrap();
    let protected = home.join("root-owned");
    fs::write(&protected, b"root-only").unwrap();
    fs::set_permissions(&protected, fs::Permissions::from_mode(0o600)).unwrap();

    let upload = |path| json!({"action": "upload", "path": path, "size": 3});
    for (path, transfer) in [
        ("no-activation", &b""[..]),
        ("no-commit", &b"\x01abc"[..]),
        ("short", &b"\x01ab"[..]),
        ("too-long", &b"\x01abcd\x01"[..]),
        ("extra", &b"\x01abc\x01extra"[..]),
    ] {
        assert_eq!(
            operation(&socket, upload(path), transfer).await["ok"],
            false,
            "{path}"
        );
        assert!(!home.join(path).exists());
    }

    let reply = operation(&socket, upload("owned.txt"), b"\x01abc\x01").await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(fs::read(home.join("owned.txt")).unwrap(), b"abc");
    let attributes = fs::metadata(home.join("owned.txt")).unwrap();
    assert_eq!(
        (
            attributes.uid(),
            attributes.gid(),
            attributes.mode() & 0o777
        ),
        (OWNER, OWNER, 0o644)
    );

    for action in [
        json!({"action": "download", "path": "other/secret"}),
        json!({"action": "download", "path": "../bob/secret"}),
        json!({"action": "download", "path": "root-owned"}),
        json!({"action": "write_text", "path": "root-owned", "text": "change", "revision": "0".repeat(64)}),
        json!({"action": "chmod", "path": "root-owned", "mode": 0o755}),
        json!({"action": "chmod", "path": "owned.txt", "mode": 0o4777}),
    ] {
        let reply = operation(&socket, action, b"\x01\x01").await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
    assert_eq!(fs::read(bob).unwrap(), b"other account");
    assert_eq!(fs::read(protected).unwrap(), b"root-only");

    let reply = operation(
        &socket,
        json!({"action": "read_text", "path": "owned.txt"}),
        b"\x01\x01",
    )
    .await;
    assert_eq!(reply["result"]["text"], "abc", "{reply}");

    fs::set_permissions(home.join("owned.txt"), fs::Permissions::from_mode(0o440)).unwrap();
    let read = json!({"action": "read_text", "path": "owned.txt"});
    let readonly = operation(&socket, read.clone(), b"\x01\x01").await;
    let edit = |snapshot: &Value, text| {
        json!({
            "action": "write_text", "path": "owned.txt", "text": text,
            "revision": snapshot["result"]["revision"],
        })
    };
    let reply = operation(&socket, edit(&readonly, "edit"), b"\x01\x01").await;
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(fs::read(home.join("owned.txt")).unwrap(), b"abc");
    fs::set_permissions(home.join("owned.txt"), fs::Permissions::from_mode(0o640)).unwrap();

    // Keep the named user's access and the owning group's narrower access.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (1_u16, 6_u16, u32::MAX),
        (2, 4, OTHER),
        (4, 0, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(permissions.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    let file_path = home.join("owned.txt");
    setxattr(&file_path, ACCESS_ACL, &acl, XattrFlags::empty()).unwrap();

    let latest = operation(&socket, read, b"\x01\x01").await;
    let reply = operation(&socket, edit(&latest, "edit"), b"\x01\x01").await;
    assert_eq!(reply["ok"], true, "{reply}");
    let stale = operation(&socket, edit(&latest, "stale"), b"\x01\x01").await;
    assert_eq!(stale["error"]["code"], "conflict", "{stale}");
    assert_eq!(
        fs::metadata(home.join("owned.txt")).unwrap().mode() & 0o777,
        0o640
    );
    assert_eq!(fs::read(home.join("owned.txt")).unwrap(), b"edit");
    let mut published_acl = [0; 64];
    let acl_length = getxattr(&file_path, ACCESS_ACL, &mut published_acl[..]).unwrap();
    assert_eq!(&published_acl[..acl_length], acl);

    let site = home.join("site");
    fs::create_dir(&site).unwrap();
    chown(&site, Some(OWNER), Some(OWNER)).unwrap();
    let child = site.join("data");
    fs::write(&child, b"site file").unwrap();
    chown(&child, Some(OWNER), Some(OWNER)).unwrap();
    let protected_child = site.join("protected");
    fs::create_dir(&protected_child).unwrap();
    fs::set_permissions(&protected_child, fs::Permissions::from_mode(0o700)).unwrap();
    let delete = json!({"action": "delete", "path": "site"});
    let reply = operation(&socket, delete.clone(), b"\x01\x01").await;
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(fs::read(&child).unwrap(), b"site file");
    assert!(protected_child.is_dir());

    fs::remove_dir(&protected_child).unwrap();
    let reply = operation(&socket, delete, b"\x01\x01").await;
    assert_eq!(reply["result"], json!({}), "{reply}");
    assert!(!site.exists());
    timeout(Duration::from_secs(5), async {
        while fs::read_dir(&home).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("lpanel-file-recovery-")
        }) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    server.kill().await.unwrap();
}

#[tokio::test]
async fn file_manager_publishes_files_with_site_modes_on_a_default_account() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let socket = dir.path().join("agent.sock");
    let mut server = spawn_agent(dir.path(), &socket, &[("alice", OWNER)]).await;
    let home = dir.path().join("home/alice");
    for (path, gid, mode) in [
        ("web", OTHER, 0o750),
        ("web/example.test", OWNER, 0o755),
        ("web/example.test/public_html", OWNER, 0o755),
    ] {
        let path = home.join(path);
        fs::create_dir(&path).unwrap();
        chown(&path, Some(OWNER), Some(gid)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    let root = "web/example.test/public_html";
    let contents = |path: &str| format!("{root}/{path}");
    let assert_mode = |path: &str, mode: u32| {
        let metadata = fs::metadata(home.join(contents(path))).unwrap();
        assert_eq!((metadata.uid(), metadata.gid()), (OWNER, OWNER), "{path}");
        assert_eq!(metadata.mode() & 0o7777, mode, "{path}");
    };
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().unix_permissions(0o777);
    zip.start_file("nested/index.html", options).unwrap();
    zip.write_all(b"site content").unwrap();
    let bytes = zip.finish().unwrap().into_inner();
    let mut transfer = vec![1];
    transfer.extend_from_slice(&bytes);
    transfer.push(1);
    let result = operation(
        &socket,
        json!({"action": "upload", "path": contents("site.zip"), "size": bytes.len()}),
        &transfer,
    )
    .await;
    assert_eq!(result["ok"], true, "{result}");
    assert_mode("site.zip", 0o644);

    for (action, path, mode) in [
        (
            json!({"action": "create", "path": contents("index.html"), "directory": false}),
            "index.html",
            0o644,
        ),
        (
            json!({"action": "create", "path": contents("assets"), "directory": true}),
            "assets",
            0o755,
        ),
        (
            json!({"action": "extract", "path": contents("site.zip"), "destination": contents("site"), "format": "zip"}),
            "site",
            0o755,
        ),
        (
            json!({"action": "chmod", "path": contents("index.html"), "mode": 0o640}),
            "index.html",
            0o640,
        ),
        (
            json!({"action": "chmod", "path": contents("index.html"), "mode": 0o755}),
            "index.html",
            0o755,
        ),
    ] {
        let result = operation(&socket, action, b"\x01\x01").await;
        assert_eq!(result["ok"], true, "{result}");
        assert_mode(path, mode);
    }
    assert_mode("site/nested", 0o755);
    assert_mode("site/nested/index.html", 0o644);
    for mode in [0o4755, 0o666, 0o777] {
        let result = operation(
            &socket,
            json!({"action": "chmod", "path": contents("index.html"), "mode": mode}),
            b"\x01\x01",
        )
        .await;
        assert_eq!(result["error"]["code"], "validation", "{result}");
    }
    assert_mode("index.html", 0o755);
    server.kill().await.unwrap();
}

#[tokio::test]
async fn incomplete_uploads_do_not_consume_file_management_capacity() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let socket = dir.path().join("agent.sock");
    let slow = [
        ("alice", OWNER),
        ("carol", OTHER + 1),
        ("delta", OTHER + 2),
        ("edgar", OTHER + 3),
    ];
    let mut users = slow.to_vec();
    users.push(("bob", OTHER));
    let mut server = spawn_agent(dir.path(), &socket, &users).await;

    let upload = json!({"action": "upload", "path": "pending", "size": 3});
    let mut connections = Vec::new();
    for (user, _) in slow {
        let (mut connection, ready) = start_for(&socket, user, upload.clone()).await;
        assert_eq!(ready["result"], json!({"ready": true}), "{ready}");
        connection.write_all(b"\x01a").await.unwrap();
        connections.push(connection);
    }

    let (_, saturated) = start_for(&socket, "bob", upload.clone()).await;
    assert_eq!(saturated["error"]["code"], "conflict", "{saturated}");
    for action in [
        json!({"action": "browse", "path": ""}),
        json!({"action": "create", "path": "fresh", "directory": false}),
        json!({"action": "download", "path": "fresh"}),
    ] {
        let (mut connection, ready) = start_for(&socket, "bob", action).await;
        assert_eq!(ready["result"], json!({"ready": true}), "{ready}");
        connection.write_all(b"\x01\x01").await.unwrap();
        connection.shutdown().await.unwrap();
        let result = response(&mut connection).await;
        assert_eq!(result["ok"], true, "{result}");
    }

    let mut canceled = connections.pop().unwrap();
    canceled.shutdown().await.unwrap();
    assert_eq!(response(&mut canceled).await["ok"], false);
    assert_eq!(canceled.read_line(&mut String::new()).await.unwrap(), 0);
    let (mut connection, ready) = start_for(&socket, "bob", upload).await;
    assert_eq!(ready["result"], json!({"ready": true}), "{ready}");
    connection.write_all(b"\x01abc\x01").await.unwrap();
    connection.shutdown().await.unwrap();
    assert_eq!(response(&mut connection).await["ok"], true);
    assert_eq!(
        fs::read(dir.path().join("home/bob/pending")).unwrap(),
        b"abc"
    );
    drop(connections);
    server.kill().await.unwrap();
}

struct TestMount(PathBuf);

impl Drop for TestMount {
    fn drop(&mut self) {
        unmount(&self.0, UnmountFlags::DETACH).unwrap();
    }
}

#[tokio::test]
async fn chmod_works_inside_a_dedicated_account_mount_and_rejects_links() {
    if !geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir_in("/run").unwrap();
    let socket = dir.path().join("agent.sock");
    let mut server = spawn_agent(dir.path(), &socket, &[("alice", OWNER)]).await;
    let home = dir.path().join("home/alice");
    match mount(
        "tmpfs",
        &home,
        "tmpfs",
        MountFlags::NODEV | MountFlags::NOSUID,
        None,
    ) {
        Ok(()) => (),
        Err(rustix::io::Errno::PERM) => return,
        Err(error) => panic!("mounting the temporary test home: {error}"),
    }
    let _mount = TestMount(home.clone());
    chown(&home, Some(OWNER), Some(OWNER)).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o711)).unwrap();
    let file = home.join("file");
    let directory = home.join("directory");
    fs::write(&file, b"test").unwrap();
    fs::create_dir(&directory).unwrap();
    chown(&file, Some(OWNER), Some(OWNER)).unwrap();
    chown(&directory, Some(OWNER), Some(OWNER)).unwrap();
    symlink(&file, home.join("symlink")).unwrap();

    for (path, mode) in [("file", 0), ("file", 0o640), ("directory", 0o710)] {
        let reply = operation(
            &socket,
            json!({"action": "chmod", "path": path, "mode": mode}),
            b"\x01\x01",
        )
        .await;
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(fs::metadata(home.join(path)).unwrap().mode() & 0o777, mode);
    }
    fs::hard_link(&file, home.join("hardlink")).unwrap();
    for path in ["symlink", "hardlink"] {
        let reply = operation(
            &socket,
            json!({"action": "chmod", "path": path, "mode": 0o755}),
            b"\x01\x01",
        )
        .await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
    assert_eq!(fs::metadata(file).unwrap().mode() & 0o777, 0o640);
    server.kill().await.unwrap();
}
