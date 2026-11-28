use std::time::Duration;

use lpanel_proto::Response;
use nix::unistd::geteuid;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const MAX_LINE_BYTES: usize = 1024 * 1024;

async fn connect() -> BufReader<UnixStream> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(lpanel_agent::serve(listener, geteuid().as_raw()));
    BufReader::new(UnixStream::connect(path).await.unwrap())
}

async fn exchange(client: &mut BufReader<UnixStream>, request: &[u8]) -> Value {
    timeout(Duration::from_secs(5), async {
        client.get_mut().write_all(request).await.unwrap();
        let mut reply = String::new();
        assert_ne!(client.read_line(&mut reply).await.unwrap(), 0);
        assert!(reply.ends_with('\n'));
        serde_json::from_str(&reply).unwrap()
    })
    .await
    .unwrap()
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
        let reply = exchange(&mut client, request).await;
        assert_eq!(reply.get("id"), Some(id));
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"]["code"], *code);
        assert!(reply.get("result").is_none());
    }

    let reply = exchange(
        &mut client,
        b"{\"id\":\"ping\",\"op\":\"system.ping\",\"params\":{}}\n",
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
    let reply = exchange(&mut client, &line).await;
    assert_eq!(reply["ok"], true);

    *line.last_mut().unwrap() = b' ';
    let reply = exchange(&mut client, &line).await;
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
