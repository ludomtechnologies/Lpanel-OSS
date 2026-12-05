use std::{
    fs::{self, Permissions},
    io::Write,
    os::unix::fs::{PermissionsExt, chown, symlink},
    path::Path,
    process::{Command, Stdio},
};

use data_encoding::BASE64;
use nix::unistd::geteuid;
use serde_json::{Value, json};

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACCOUNT_ID: u32 = 65532;
const DOCROOT: &str = ".lpanel-app-fixture/public";

fn run(command: &mut Command, input: &[u8]) -> Vec<u8> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn worker(
    home: &Path,
    operation: &Value,
    data: &[u8],
) -> Result<Value, lpanel_proto::ResponseError> {
    let mut request = json!({
        "work": {"user": "alice", "id": ID, "operation": operation, "size": data.len()},
        "docroot": (!operation["deploy"].is_null() || !operation["target"].is_null()).then_some(DOCROOT)
    });
    let reply = invoke_worker(home, &request, data)?;
    let mut result = reply["result"].clone();
    let prepared = &reply["prepared"];
    if prepared.is_null() {
        return Ok(result);
    }
    request["work"]["size"] = json!(0);
    request["publication"] = json!({"switch": prepared});
    let published = invoke_worker(home, &request, b"");
    let cleanup = match &published {
        Ok(reply) => &reply["cleanup"],
        Err(_) => &prepared["directory"],
    };
    if !cleanup.is_null() {
        request["publication"] = json!({"cleanup": cleanup});
        invoke_worker(home, &request, b"").unwrap();
    }
    let outcome = published.map(|_| json!({"revision": prepared["revision"]}));
    if operation["action"] == "push" {
        result["deployment"] = outcome.unwrap_or_else(|error| json!({"error": error.message}));
        Ok(result)
    } else {
        outcome
    }
}

fn invoke_worker(
    home: &Path,
    request: &Value,
    body: &[u8],
) -> Result<Value, lpanel_proto::ResponseError> {
    let mut input = serde_json::to_vec(request).unwrap();
    input.push(b'\n');
    input.extend_from_slice(body);
    let output = run(
        Command::new(home.with_file_name("lpanel-agent"))
            .args([
                "git-worker",
                &ACCOUNT_ID.to_string(),
                &ACCOUNT_ID.to_string(),
            ])
            .env_clear()
            .current_dir(home),
        &input,
    );
    serde_json::from_slice(&output).unwrap()
}

fn git(directory: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    run(
        Command::new("/usr/bin/git")
            .current_dir(directory)
            .env_clear()
            .env("PATH", "/usr/bin")
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=git@example.test",
            ])
            .args(args),
        input,
    )
}

fn packet(data: &[u8]) -> Vec<u8> {
    let mut packet = format!("{:04x}", data.len() + 4).into_bytes();
    packet.extend_from_slice(data);
    packet
}

fn commit(work: &Path) -> String {
    git(work, &["add", "."], b"");
    git(work, &["commit", "-m", "fixture"], b"");
    String::from_utf8(git(work, &["rev-parse", "HEAD"], b""))
        .unwrap()
        .trim()
        .to_owned()
}

fn push(home: &Path, work: &Path, before: &str, after: &str, target: &Value) -> Value {
    let mut body = packet(format!("{before} {after} refs/heads/main\0 report-status\n").as_bytes());
    body.extend_from_slice(b"0000");
    body.extend(git(
        work,
        &["pack-objects", "--stdout", "--revs"],
        format!("{after}\n").as_bytes(),
    ));
    let response = worker(home, &json!({"action": "push", "deploy": target}), &body).unwrap();
    let data = BASE64
        .decode(response["data"].as_str().unwrap().as_bytes())
        .unwrap();
    assert!(
        data.windows(b"ok refs/heads/main".len())
            .any(|part| part == b"ok refs/heads/main")
    );
    response
}

#[test]
fn git_worker_pushes_clones_and_publishes_only_valid_trees() {
    if !geteuid().is_root() || !Path::new("/usr/bin/git").is_file() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    // The worker re-executes the agent after dropping privileges. The checkout
    // and Cargo target may be below a directory that only root can traverse.
    let binary = fixture.path().join("lpanel-agent");
    fs::copy(env!("CARGO_BIN_EXE_lpanel-agent"), &binary).unwrap();
    fs::set_permissions(fixture.path(), Permissions::from_mode(0o755)).unwrap();
    let home = fixture.path().join("home");
    let home = home.as_path();
    let domain = "example.test";
    let web = home.join("web");
    let site = web.join(domain);
    let default = site.join("public_html");
    let docroot = site.join(DOCROOT);
    fs::create_dir_all(&default).unwrap();
    fs::create_dir_all(&docroot).unwrap();
    for directory in [home, &web, &site, &docroot] {
        chown(directory, Some(ACCOUNT_ID), Some(ACCOUNT_ID)).unwrap();
        fs::set_permissions(directory, Permissions::from_mode(0o755)).unwrap();
    }
    let mut target = json!({"domain": domain, "name": "project", "attempt": "b".repeat(32)});
    let initialize = json!({"action": "initialize"});
    worker(home, &initialize, b"").unwrap();
    worker(home, &initialize, b"").unwrap();
    let repo = home.join(format!(".lpanel-git/{ID}.git"));
    assert!(repo.join("HEAD").is_file());
    let advertisement =
        worker(home, &json!({"action": "advertise", "receive": true}), b"").unwrap();
    let data = BASE64
        .decode(advertisement["data"].as_str().unwrap().as_bytes())
        .unwrap();
    assert!(data.ends_with(b"0000"));

    let work = tempfile::tempdir().unwrap();
    let work = work.path();
    git(work, &["init", "--initial-branch=main"], b"");
    fs::write(work.join(".lpanel-deploy.json"), br#"{"publish":"public"}"#).unwrap();
    fs::create_dir(work.join("public")).unwrap();
    fs::write(work.join("public/index.html"), "first").unwrap();
    let first = commit(work);
    let published = docroot.join("git-project");
    fs::write(&published, "obstruction").unwrap();
    let result = push(home, work, &"0".repeat(40), &first, &target);
    let message = "deployment path is already in use";
    assert_eq!(result["deployment"]["error"], message);
    let status = worker(
        home,
        &json!({"action": "deployment_status", "target": target}),
        b"",
    )
    .unwrap();
    assert_eq!(status, json!({"error": message}));
    assert_eq!(fs::read_to_string(&published).unwrap(), "obstruction");

    fs::remove_file(&published).unwrap();
    target["attempt"] = json!("f".repeat(32));
    let redeploy = worker(home, &json!({"action": "deploy", "target": target}), b"").unwrap();
    assert_eq!(redeploy["revision"], first);
    assert!(!default.join("git-project").exists());
    assert_eq!(
        fs::read_to_string(published.join("index.html")).unwrap(),
        "first"
    );

    let advertise = worker(home, &json!({"action": "advertise", "receive": false}), b"").unwrap();
    let data = BASE64
        .decode(advertise["data"].as_str().unwrap().as_bytes())
        .unwrap();
    assert!(String::from_utf8_lossy(&data).contains(&first));
    let mut fetch = packet(format!("want {first}\n").as_bytes());
    fetch.extend_from_slice(b"00000009done\n");
    let response = worker(home, &json!({"action": "fetch"}), &fetch).unwrap();
    let data = BASE64
        .decode(response["data"].as_str().unwrap().as_bytes())
        .unwrap();
    assert!(data.windows(4).any(|part| part == b"PACK"));

    symlink("/etc/passwd", work.join("public/bad")).unwrap();
    let second = commit(work);
    target["attempt"] = json!("c".repeat(32));
    let result = push(home, work, &first, &second, &target);
    assert!(
        result["deployment"]["error"]
            .as_str()
            .unwrap()
            .contains("only files and directories")
    );
    assert_eq!(
        fs::read_to_string(published.join("index.html")).unwrap(),
        "first"
    );
    assert!(!published.join("bad").exists());

    fs::remove_file(work.join("public/bad")).unwrap();
    fs::write(work.join("public/index.html"), "second release").unwrap();
    let third = commit(work);
    let pushed = push(home, work, &second, &third, &Value::Null);
    assert!(pushed["deployment"].is_null());
    // Old releases used a plain repository ID as the marker.
    fs::write(published.join(".lpanel-git-release"), ID).unwrap();
    // Git replacement refs cannot substitute a different committed tree.
    fs::create_dir_all(repo.join("refs/replace")).unwrap();
    fs::write(repo.join("refs/replace").join(&third), format!("{first}\n")).unwrap();
    target["attempt"] = json!("d".repeat(32));
    let deploy = json!({"action": "deploy", "target": target});
    let result = worker(home, &deploy, b"").unwrap();
    assert_eq!(result["revision"], third);
    assert_eq!(
        fs::read_to_string(published.join("index.html")).unwrap(),
        "second release"
    );
    let result = worker(
        home,
        &json!({"action": "deployment_status", "target": target}),
        b"",
    )
    .unwrap();
    assert_eq!(result["revision"], third);

    let external = tempfile::tempdir().unwrap();
    fs::rename(&docroot, site.join("saved")).unwrap();
    symlink(external.path(), &docroot).unwrap();
    assert!(worker(home, &deploy, b"").is_err());
    fs::write(work.join("public/index.html"), "fourth release").unwrap();
    let fourth = commit(work);
    target["attempt"] = json!("e".repeat(32));
    let result = push(home, work, &third, &fourth, &target);
    assert_eq!(
        result["deployment"]["error"],
        "repository or deployment path is unavailable"
    );
    assert_eq!(external.path().read_dir().unwrap().count(), 0);
    worker(home, &json!({"action": "retire"}), b"").unwrap();
    worker(home, &json!({"action": "retire"}), b"").unwrap();
    assert!(!repo.exists());
    assert!(
        home.join(format!(".lpanel-git/retired-{ID}.git"))
            .join("HEAD")
            .is_file()
    );
}
