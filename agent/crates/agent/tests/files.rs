use std::{
    fs,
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
    let op = if action["action"] == "upload" {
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
        (OWNER, OWNER, 0o600)
    );

    for action in [
        json!({"action": "download", "path": "other/secret"}),
        json!({"action": "download", "path": "../bob/secret"}),
        json!({"action": "download", "path": "root-owned"}),
        json!({"action": "write_text", "path": "root-owned", "text": "change", "revision": "0".repeat(64)}),
        json!({"action": "chmod", "path": "root-owned", "mode": 0o777}),
        json!({"action": "chmod", "path": "owned.txt", "mode": 0o4777}),
    ] {
        let reply = operation(&socket, action, b"\x01\x01").await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
    assert_eq!(fs::read(bob).unwrap(), b"other account");
    assert_eq!(fs::read(protected).unwrap(), b"root-only");

    let refused = operation(
        &socket,
        json!({"action": "chmod", "path": "owned.txt", "mode": 0}),
        b"\x01\x01",
    )
    .await;
    assert_eq!(refused["error"]["code"], "conflict", "{refused}");
    assert_eq!(
        fs::metadata(home.join("owned.txt")).unwrap().mode() & 0o777,
        0o600
    );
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
                .starts_with(".lpanel-files-delete-")
        }) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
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
            json!({"action": "chmod", "path": path, "mode": 0o777}),
            b"\x01\x01",
        )
        .await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
    assert_eq!(fs::metadata(file).unwrap().mode() & 0o777, 0o640);
    server.kill().await.unwrap();
}
