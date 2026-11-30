use std::{env, fmt::Write, fs, os::unix::fs::PermissionsExt, time::Duration};

use lpanel_proto::Response;
use nix::unistd::geteuid;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    process::Command,
    time::{sleep, timeout},
};

const MAX_LINE_BYTES: usize = 1024 * 1024;

async fn connect() -> BufReader<UnixStream> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(lpanel_agent::serve(listener, geteuid().as_raw()));
    BufReader::new(UnixStream::connect(path).await.unwrap())
}

async fn exchange(client: &mut BufReader<UnixStream>, request: &[u8], wait: Duration) -> Value {
    timeout(wait, async {
        client.get_mut().write_all(request).await.unwrap();
        let mut reply = String::new();
        assert_ne!(client.read_line(&mut reply).await.unwrap(), 0);
        assert!(reply.ends_with('\n'));
        serde_json::from_str(&reply).unwrap()
    })
    .await
    .unwrap()
}

async fn rebuild_request(client: &mut BufReader<UnixStream>, op: &str, params: Value) -> Value {
    let mut request = serde_json::to_vec(&json!({"id": op, "op": op, "params": params})).unwrap();
    assert!(request.len() <= MAX_LINE_BYTES);
    request.push(b'\n');
    // Allow the server to enforce its normal 30-second request deadline.
    let mut reply = exchange(client, &request, Duration::from_secs(35)).await;
    assert_eq!(reply["ok"], true, "{op}: {}", reply["error"]);
    reply["result"].take()
}

#[tokio::test]
async fn many_account_rebuild_meets_the_socket_deadline() {
    const SOCKET_ENV: &str = "LPANEL_REBUILD_TEST_SOCKET";
    if let Some(path) = env::var_os(SOCKET_ENV) {
        // Serve in a fresh process so the test can set the system domains and
        // exercise the real configuration lock independently of other tests.
        let listener = UnixListener::bind(path).unwrap();
        lpanel_agent::serve(listener, geteuid().as_raw())
            .await
            .unwrap();
        return;
    }

    const ACCOUNTS: usize = 40_000;
    const CHUNK_SIZE: usize = 4_000;
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("agent.sock");
    let state_dir = root.path().join("var/lib/lpanel-agent");
    let records = state_dir.join("accounts");
    fs::create_dir_all(&records).unwrap();
    let journals = state_dir.join("transactions");
    fs::create_dir(&journals).unwrap();
    fs::set_permissions(&journals, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(root.path().join("etc/php/8.3/fpm/pool.d")).unwrap();

    let mut passwd = String::new();
    let mut shadow = String::new();
    let mut groups = String::new();
    for index in 0..ACCOUNTS {
        let user = format!("tenant{index:05}");
        let id = 10_000 + index;
        writeln!(
            passwd,
            "{user}:x:{id}:{id}:Lpanel hosting account:/home/{user}:/usr/sbin/nologin"
        )
        .unwrap();
        writeln!(shadow, "{user}:!:20000:0:99999:7:::").unwrap();
        writeln!(groups, "{user}:x:{id}:").unwrap();
        let record = records.join(format!("{user}.json"));
        fs::write(&record, json!({"disk_mb":null,"state":{
            "phase":"ready","owner":{"uid":id,"gid":id},"suspended":false,"quota_enforced":false,
        }}).to_string()).unwrap();
        fs::set_permissions(record, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(root.path().join("etc/passwd"), passwd).unwrap();
    fs::write(root.path().join("etc/group"), groups).unwrap();
    let shadow_path = root.path().join("etc/shadow");
    fs::write(&shadow_path, shadow).unwrap();
    fs::set_permissions(shadow_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut server = Command::new(env::current_exe().unwrap())
        .args(["--exact", "many_account_rebuild_meets_the_socket_deadline"])
        .env(SOCKET_ENV, &socket)
        .env("LPANEL_ROOT", root.path())
        .env("LPANEL_ADMIN_DOMAIN", "admin.example.net")
        .env("LPANEL_PANEL_DOMAIN", "panel.example.net")
        .env("LPANEL_MAIL_HOST", "mail.example.net")
        .env("LPANEL_LANDING_DOMAIN", "example.net")
        .env_remove("LPANEL_ACCOUNT_PORTAL_DOMAIN")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stream = timeout(Duration::from_secs(5), async {
        loop {
            assert!(
                server.try_wait().unwrap().is_none(),
                "agent exited before accepting connections"
            );
            if let Ok(stream) = UnixStream::connect(&socket).await {
                break stream;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut client = BufReader::new(stream);
    let chunks = ACCOUNTS.div_ceil(CHUNK_SIZE);
    let session = rebuild_request(
        &mut client,
        "system.rebuild_begin",
        json!({"chunks": chunks}),
    )
    .await;
    let session_id = session["session_id"].as_str().unwrap();
    for index in 0..chunks {
        let range = index * CHUNK_SIZE..((index + 1) * CHUNK_SIZE).min(ACCOUNTS);
        let accounts: Vec<_> = range
            .clone()
            .map(|id| json!({"user": format!("tenant{id:05}"), "suspended": false}))
            .collect();
        let sites: Vec<_> = range.map(|id| {
            json!({
                "user": format!("tenant{id:05}"),
                "domain": format!("site{id:05}.example.com"),
                "aliases": [format!("www.site{id:05}.example.com"), format!("app.site{id:05}.example.com"), format!("shop.site{id:05}.example.com")],
                "php": "8.3",
            })
        }).collect();
        let append = rebuild_request(
            &mut client,
            "system.rebuild_append",
            json!({
                "session_id": session_id, "index": index, "accounts": accounts, "sites": sites,
            }),
        )
        .await;
        assert_eq!(append["next_index"], index + 1);
    }
    let preview = rebuild_request(
        &mut client,
        "system.rebuild",
        json!({
            "dry_run": true, "session_id": session_id,
        }),
    )
    .await;
    let paths = preview["create"].as_array().unwrap();
    assert_eq!(paths.len(), 2 * ACCOUNTS);
    assert_eq!(
        paths[0],
        "/etc/nginx/lpanel/sites/site00000.example.com.conf"
    );
    assert_eq!(
        paths[2 * ACCOUNTS - 1],
        "/etc/php/8.3/fpm/pool.d/lp-tenant39999.conf"
    );
    for key in ["change", "delete", "unmanaged"] {
        assert_eq!(preview[key], json!([]));
    }
    assert_eq!(fs::read_dir(journals).unwrap().count(), 0);
    assert_eq!(
        fs::read_dir(root.path().join("etc/php/8.3/fpm/pool.d"))
            .unwrap()
            .count(),
        0
    );
    assert!(!root.path().join("etc/nginx").exists());
    server.kill().await.unwrap();
}

#[tokio::test]
async fn ping_and_invalid_requests() {
    let mut client = connect().await;
    let cases: &[(&[u8], Value, &str)] = &[
        (b"{\n", Value::Null, "validation"),
        (
            b"{\"id\":\"missing-op\",\"op\":\"system.unknown\",\"params\":{}}\n",
            json!("missing-op"),
            "not_found",
        ),
        (
            b"{\"id\":\"extra\",\"op\":\"system.ping\",\"params\":{},\"extra\":true}\n",
            Value::Null,
            "validation",
        ),
        (
            b"{\"id\":\"extra-param\",\"op\":\"system.ping\",\"params\":{\"extra\":true}}\n",
            json!("extra-param"),
            "validation",
        ),
        (
            b"{\"id\":\"array-params\",\"op\":\"system.ping\",\"params\":[]}\n",
            Value::Null,
            "validation",
        ),
        (
            b"[\"array\",\"system.ping\",{}]\n",
            Value::Null,
            "validation",
        ),
    ];

    for (request, id, code) in cases {
        let reply = exchange(&mut client, request, Duration::from_secs(5)).await;
        assert_eq!(reply.get("id"), Some(id));
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"]["code"], *code);
        assert!(reply.get("result").is_none());
    }

    let reply = exchange(
        &mut client,
        b"{\"id\":\"ping\",\"op\":\"system.ping\",\"params\":{}}\n",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        reply,
        json!({"id": "ping", "ok": true, "result": {"pong": true}})
    );
}

#[tokio::test]
async fn enforces_line_limit_in_bytes() {
    let mut client = connect().await;
    let mut line = br#"{"id":"limit","op":"system.ping","params":{}}"#.to_vec();
    line.resize(MAX_LINE_BYTES, b' ');
    line.push(b'\n');
    let reply = exchange(&mut client, &line, Duration::from_secs(5)).await;
    assert_eq!(reply["ok"], true);

    *line.last_mut().unwrap() = b' ';
    let reply = exchange(&mut client, &line, Duration::from_secs(5)).await;
    assert_eq!(reply["id"], Value::Null);
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"]["code"], "validation");
    let mut trailing = String::new();
    assert_eq!(
        timeout(Duration::from_secs(5), client.read_line(&mut trailing))
            .await
            .unwrap()
            .unwrap(),
        0,
    );
}

#[test]
fn rejects_unknown_response_fields() {
    let invalid_responses = [
        r#"{"id":"1","ok":true,"result":{},"extra":true}"#,
        r#"{"id":"1","ok":false,"error":{"code":"validation","message":"invalid","extra":true}}"#,
    ];
    for response in invalid_responses {
        assert!(serde_json::from_str::<Response>(response).is_err());
    }
}
