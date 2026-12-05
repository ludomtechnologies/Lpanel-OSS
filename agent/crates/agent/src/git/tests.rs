use std::{
    fs,
    future::Future,
    io::Write,
    os::unix::process::ExitStatusExt,
    pin::Pin,
    process::{ExitStatus, Output},
    sync::Arc,
};

use serde_json::from_slice;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::Notify,
    time::timeout,
};

use super::*;
use crate::{
    command::CommandRunner,
    config_txn::{ConfigGuard, RecoveryHealth},
    fs_root::FsRoot,
    templates::vhost_path,
};

const DOMAIN: &str = "alice.example.test";
const VHOST: &str = "# managed-by: lpanel\n# lpanel-account: alice\nserver {\n    server_name alice.example.test;\n    root /home/alice/web/alice.example.test/public_html;\n}\n";

struct SlowGit {
    started: Notify,
    finish: Notify,
    paths: [Identity; 2],
}

impl CommandRunner for SlowGit {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(command.args[0], "git-worker");
            let mut input = command.stdin_bytes().unwrap().split(|&byte| byte == b'\n');
            let request: WorkerRequest = from_slice(input.next().unwrap()).unwrap();
            let reply = match request.publication {
                None => {
                    self.started.notify_one();
                    self.finish.notified().await;
                    WorkerReply {
                        result: json!({"data": "MDAwMA==", "deployment": null}),
                        prepared: Some(StagedRelease {
                            revision: "a".repeat(40),
                            directory: (1, 2),
                            paths: self.paths,
                        }),
                        ..WorkerReply::default()
                    }
                }
                Some(Publication::Switch(_)) => panic!("site changed before publication"),
                Some(Publication::Cleanup(_)) => WorkerReply::default(),
            };
            command
                .output_file()
                .unwrap()
                .try_clone()?
                .write_all(&serde_json::to_vec(&Ok::<_, ResponseError>(reply))?)?;
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        })
    }
}

#[tokio::test]
async fn slow_push_allows_configuration_writes_and_rechecks_the_site_before_publication() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let agent = Owner {
        uid: geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    };
    let owner = if geteuid().is_root() {
        Owner {
            uid: 23001,
            gid: 23001,
        }
    } else {
        agent
    };
    for path in ["etc/nginx/lpanel/sites", "home"] {
        fs::create_dir_all(root.path().join(path)).unwrap();
    }
    fs.write_atomic(
        "/etc/passwd",
        format!(
            "alice:x:{}:{}:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
            owner.uid, owner.gid
        )
        .as_bytes(),
        0o644,
        agent,
    )
    .unwrap();
    fs.write_atomic(
        "/etc/group",
        format!("alice:x:{}:\n", owner.gid).as_bytes(),
        0o644,
        agent,
    )
    .unwrap();
    fs.write_atomic("/etc/shadow", b"alice:!:20000:0:99999:7:::\n", 0o600, agent)
        .unwrap();
    fs.private_directory(std::path::Path::new("/var/lib/lpanel-agent/accounts"))
        .unwrap();
    fs.write_atomic(
        "/var/lib/lpanel-agent/accounts/alice.json",
        &serde_json::to_vec(&json!({
            "disk_mb": null, "state": {"phase": "ready", "owner": owner,
            "suspended": false, "quota_enforced": false}
        }))
        .unwrap(),
        0o600,
        agent,
    )
    .unwrap();
    fs.create_account_home("alice", owner, agent.gid).unwrap();
    let site = root.path().join("home/alice/web").join(DOMAIN);
    let docroot = site.join("public_html");
    fs::create_dir_all(&docroot).unwrap();
    fs.write_atomic(vhost_path(DOMAIN), VHOST.as_bytes(), 0o644, agent)
        .unwrap();
    // The running agent creates the directory before accepting requests.
    drop(fs.lock_configuration().unwrap());
    let runner = Arc::new(SlowGit {
        started: Notify::new(),
        finish: Notify::new(),
        paths: [&site, &docroot].map(|path| identity(&File::open(path).unwrap()).unwrap()),
    });
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    let work = serde_json::from_value(json!({
        "user": "alice", "id": "a".repeat(32), "size": 1,
        "operation": {"action": "push", "deploy": {"domain": DOMAIN, "name": "project", "attempt": "b".repeat(32)}}
    })).unwrap();
    let (client, mut agent_stream) = tokio::net::UnixStream::pair().unwrap();
    let git_ops = ops.clone();
    let task = tokio::spawn(async move {
        let (mut read, mut write) = agent_stream.split();
        serve_validated(
            "push".to_owned(),
            Ok(work),
            &mut read,
            &mut write,
            &git_ops,
            Instant::now() + crate::REQUEST_TIMEOUT,
        )
        .await
    });
    let (read, mut write) = client.into_split();
    let mut read = BufReader::new(read);
    let mut line = String::new();
    read.read_line(&mut line).await.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["result"]["ready"],
        true,
        "{line}"
    );
    write.write_all(b"\x01x\x01").await.unwrap();
    write.shutdown().await.unwrap();
    timeout(Duration::from_secs(5), runner.started.notified())
        .await
        .unwrap();

    let guard = ConfigGuard::acquire(
        &fs,
        runner.as_ref(),
        Instant::now() + Duration::from_secs(10),
        &ops.recovery,
    )
    .await
    .unwrap();
    let other_site = vhost_path("bob.example.test");
    let other_vhost = VHOST.replace("alice", "bob");
    fs.write_atomic(&other_site, other_vhost.as_bytes(), 0o644, agent)
        .unwrap();
    assert_eq!(
        fs::read_to_string(root.path().join(other_site.strip_prefix("/").unwrap())).unwrap(),
        other_vhost
    );
    // Replace Alice's vhost while retaining the same owner and document root.
    fs.write_atomic(
        vhost_path(DOMAIN),
        format!("{VHOST}# changed\n").as_bytes(),
        0o644,
        agent,
    )
    .unwrap();
    drop(guard);
    runner.finish.notify_one();

    line.clear();
    read.read_line(&mut line).await.unwrap();
    let response = serde_json::from_str::<Value>(&line).unwrap();
    assert_eq!(response["result"]["data"], "MDAwMA==");
    assert_eq!(
        response["result"]["deployment"]["error"],
        "site or account changed during Git deployment"
    );
    assert!(!docroot.join("git-project").exists());
    task.await.unwrap().unwrap();
}
