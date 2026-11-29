use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn startup_refuses_operations_and_prints_repair_instructions_for_an_unrecoverable_journal() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("var/lib/lpanel-agent/transactions");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let journal = state.join("broken.json");
    fs::write(&journal, b"incomplete/corrupted transaction journal").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let socket = root.path().join("agent.sock");
    let user = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_lpanel-agent"))
        .env("LPANEL_ROOT", root.path())
        .env("LPANEL_AGENT_SOCKET", &socket)
        .env("LPANEL_ALLOWED_USER", user.name)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        !socket.exists(),
        "the agent bound a socket before completing recovery"
    );
    assert!(journal.exists(), "failed recovery discarded its journal");
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(logs.contains("agent startup refused"), "{logs}");
    assert!(logs.contains("repair recovery journals/backups"), "{logs}");
    assert!(
        logs.contains("do not delete unrecovered journals"),
        "{logs}"
    );
    assert!(logs.contains("broken.json"), "{logs}");
}
