use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use nix::unistd::{User, geteuid};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::Command,
    time::{sleep, timeout},
};

async fn request(client: &mut BufReader<UnixStream>, op: &str, params: Value) -> Value {
    timeout(Duration::from_secs(5), async {
        let mut request =
            serde_json::to_vec(&json!({"id": op, "op": op, "params": params})).unwrap();
        request.push(b'\n');
        client.get_mut().write_all(&request).await.unwrap();
        let mut reply = String::new();
        assert_ne!(client.read_line(&mut reply).await.unwrap(), 0);
        serde_json::from_str(&reply).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn startup_serves_health_and_blocks_config_writes_for_an_unrecoverable_journal() {
    if !geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir_in("/run").unwrap();
    let state = root.path().join("var/lib/lpanel-agent/transactions");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let journal = state.join("broken.json");
    let contents = b"incomplete/corrupted transaction journal";
    fs::write(&journal, contents).unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let etc = root.path().join("etc");
    fs::create_dir(&etc).unwrap();
    fs::write(etc.join("passwd"), b"root:x:0:0:root:/root:/bin/bash\n").unwrap();
    let socket = root.path().join("agent.sock");
    let user = User::from_uid(geteuid()).unwrap().unwrap();
    let mut agent = Command::new(env!("CARGO_BIN_EXE_lpanel-agent"))
        .env("LPANEL_ROOT", root.path())
        .env("LPANEL_AGENT_SOCKET", &socket)
        .env("LPANEL_ALLOWED_USER", user.name)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stream = timeout(Duration::from_secs(5), async {
        loop {
            assert!(
                agent.try_wait().unwrap().is_none(),
                "agent exited during recovery"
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
    let info = request(&mut client, "system.info", json!({})).await;
    let health = &info["result"]["health"];
    assert_eq!(health["status"], "degraded");
    assert!(
        health["recovery_errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("broken.json"),
        "{info}"
    );
    let create = request(&mut client, "account.create", json!({"user": "alice"})).await;
    assert_eq!(create["ok"], false);
    assert!(
        create["error"]["message"]
            .as_str()
            .unwrap()
            .contains("broken.json"),
        "{create}"
    );
    let restart = request(
        &mut client,
        "service.restart",
        json!({"service": "nginx", "confirmed": true, "operation_id": 1}),
    )
    .await;
    assert_eq!(restart["result"]["status"], "running");
    timeout(Duration::from_secs(5), async {
        loop {
            let operation = request(
                &mut client,
                "service.operation",
                json!({"service": "nginx", "operation_id": 1}),
            )
            .await;
            if operation["result"]["status"] != "running" {
                assert_eq!(
                    operation["result"]["error"]["code"], "conflict",
                    "{operation}"
                );
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fs::read(&journal).unwrap(), contents);
    let ping = request(&mut client, "system.ping", json!({})).await;
    assert_eq!(ping["result"]["pong"], true);
    agent.kill().await.unwrap();
}
