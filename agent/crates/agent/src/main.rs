use std::{
    env, fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, chown},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use nix::{
    sys::stat::{Mode, umask},
    unistd::User,
};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

const DEFAULT_SOCKET: &str = "/run/lpanel/agent.sock";
const DEFAULT_ALLOWED_USER: &str = "lpanel";

fn validate_socket_path(path: &Path) -> io::Result<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    let Some(parent) = path.parent().filter(|_| {
        path.is_absolute()
            && path.file_name().is_some()
            && !raw.ends_with(b"/")
            && !raw.ends_with(b"/.")
    }) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent socket path must be absolute and name a socket",
        ));
    };

    // Check from the root down so each name is looked up in a directory
    // already verified to be under root's control.
    let mut directory = PathBuf::new();
    for component in parent.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agent socket path must not traverse parent directories",
            ));
        }
        directory.push(component);
        let metadata = fs::symlink_metadata(&directory)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("untrusted agent socket directory: {}", directory.display()),
            ));
        }
    }
    Ok(())
}

async fn bind_socket(path: &Path, gid: u32) -> io::Result<UnixListener> {
    validate_socket_path(path)?;

    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            // A previous agent may have exited before removing the pathname.
            match timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                }
                Ok(Err(error)) => return Err(error),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "agent socket is in use",
                    ));
                }
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "agent socket path is occupied",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    // This runs on the main thread before any connection tasks are spawned.
    let previous_mask = umask(Mode::from_bits_truncate(0o777));
    let listener = UnixListener::bind(path);
    umask(previous_mask);
    let listener = listener?;

    let permissions = fs::Permissions::from_mode(0o660);
    if let Err(error) =
        chown(path, Some(0), Some(gid)).and_then(|()| fs::set_permissions(path, permissions))
    {
        if let Err(cleanup_error) = fs::remove_file(path) {
            tracing::warn!(%cleanup_error, "failed to remove agent socket after setup error");
        }
        return Err(error);
    }
    Ok(listener)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    match env::args_os().nth(1).as_deref() {
        Some(action) if action == "app-store-run" => {
            lpanel_agent::run_app_store(env::args().skip(2)).await?;
            return Ok(());
        }
        Some(action)
            if matches!(
                action.to_str(),
                Some("refresh-account-php" | "retire-account-limits" | "resume-account-limits")
            ) =>
        {
            let action = action
                .to_str()
                .ok_or_else(|| io::Error::other("invalid account limit command"))?;
            lpanel_agent::account_limits_command(action).await?;
            return Ok(());
        }
        Some(action) if action == "ssh-component-release" => {
            lpanel_agent::ssh::activate_release_component().await?;
            return Ok(());
        }
        Some(action) if action == "ssh-probe" => {
            lpanel_agent::ssh::verify_release_connection().await?;
            return Ok(());
        }
        Some(action) if action == "ssh-serve" => {
            lpanel_agent::ssh::serve_connection()?;
            return Ok(());
        }
        Some(action) if action == "ssh-authorize" => {
            lpanel_agent::ssh::authorize(env::args_os().skip(2)).await?;
            return Ok(());
        }
        Some(action) if action == "ssh-open-session" => {
            if let Err(error) = lpanel_agent::ssh::open_ssh_session().await {
                println!("{error}");
                return Err(error.into());
            }
            return Ok(());
        }
        Some(action) if action == "terminal-serve" => {
            let user = User::from_name(DEFAULT_ALLOWED_USER)?
                .ok_or_else(|| io::Error::other("terminal API user does not exist"))?;
            lpanel_agent::ssh::serve_terminal(user.uid.as_raw()).await?;
            return Ok(());
        }
        Some(action) if action == "image-worker" => {
            lpanel_agent::run_image_worker(env::args_os().skip(2)).await?;
            return Ok(());
        }
        Some(action) if action == "files-worker" => {
            lpanel_agent::files::worker(env::args().skip(2))?;
            return Ok(());
        }
        Some(action) if action == "prepare-site-logs" => {
            lpanel_agent::prepare_site_logs(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "detach-site-logs" => {
            lpanel_agent::detach_site_logs(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "rotate-site-logs" => {
            lpanel_agent::rotate_site_logs(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "prepare-phpmyadmin-storage" => {
            lpanel_agent::prepare_phpmyadmin_storage(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "prepare-waf-audit-storage" => {
            lpanel_agent::prepare_waf_audit_storage(
                &lpanel_agent::fs_root::FsRoot::from_env()?,
                &lpanel_agent::command::RealRunner,
            )
            .await?;
            return Ok(());
        }
        Some(action) if action == "retain-waf-audit-events" => {
            lpanel_agent::retain_waf_audit_events(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "prune-waf-audit-storage" => {
            lpanel_agent::prune_waf_audit_storage(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "unmount-phpmyadmin-storage" => {
            lpanel_agent::unmount_phpmyadmin_storage(&lpanel_agent::fs_root::FsRoot::from_env()?)?;
            return Ok(());
        }
        Some(action) if action == "check-mysql" => {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            lpanel_agent::check_mysql(&fs)
                .await
                .map_err(|error| io::Error::other(error.message))?;
            return Ok(());
        }
        Some(action) if action == "cleanup-phpmyadmin-logins" => {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            lpanel_agent::cleanup_phpmyadmin_logins(&fs)
                .await
                .map_err(|error| io::Error::other(error.message))?;
            return Ok(());
        }
        Some(action) if action == "revoke-phpmyadmin-logins" => {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            lpanel_agent::revoke_phpmyadmin_logins(&fs)
                .await
                .map_err(|error| io::Error::other(error.message))?;
            return Ok(());
        }
        Some(action) if action == "recover-phpmyadmin-logins" => {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            lpanel_agent::recover_phpmyadmin_logins(&fs)
                .await
                .map_err(|error| io::Error::other(error.message))?;
            return Ok(());
        }
        Some(action)
            if matches!(
                action.to_str(),
                Some(
                    "ftp-check" | "ftp-launch" | "ftp-probe" | "ftp-apply-logins" | "ftp-configure"
                )
            ) =>
        {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            match action.to_str() {
                Some("ftp-check") => lpanel_agent::check_ftp(&fs).await?,
                Some("ftp-launch") => lpanel_agent::launch_ftp(&fs).await?,
                Some("ftp-probe") => lpanel_agent::probe_ftp(&fs).await?,
                _ => {
                    lpanel_agent::apply_ftp(
                        &fs,
                        &lpanel_agent::command::RealRunner,
                        action == "ftp-configure",
                    )
                    .await?
                }
            }
            return Ok(());
        }
        Some(action) if action == "ftp-reload" => {
            let pid = env::args()
                .nth(2)
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| io::Error::other("missing FTPS main process"))?;
            lpanel_agent::reload_ftp(pid).await?;
            return Ok(());
        }
        Some(action) if action == "ftp-reserve-ports" => {
            return Ok(lpanel_agent::reserve_ftp_ports(
                &lpanel_agent::fs_root::FsRoot::from_env()?,
            )?);
        }
        Some(action) if action == "ftp-check-tenant-bind" => {
            return Ok(lpanel_agent::check_tenant_bind()?);
        }
        Some(action) if action == "cron-exec" => return Ok(lpanel_agent::launch_cron_job()?),
        Some(action) if matches!(action.to_str(), Some("run-hosted-app" | "check-hosted-app")) => {
            lpanel_agent::launch_hosted_app(action == "check-hosted-app").await?;
            return Ok(());
        }
        Some(action) if action == "run-hosted-network" => {
            let user = env::args()
                .nth(2)
                .ok_or_else(|| io::Error::other("missing hosted app account"))?;
            lpanel_agent::launch_hosted_network(&user).await?;
            return Ok(());
        }
        Some(action) if action == "hosted-project" => {
            lpanel_agent::launch_hosted_project(&env::args().skip(2).collect::<Vec<_>>())?;
            return Ok(());
        }
        Some(action) if action == "remove-firewall" => {
            lpanel_agent::remove_firewall(&lpanel_agent::fs_root::FsRoot::from_env()?).await?;
            return Ok(());
        }
        Some(action) if action == "retire-firewall" => {
            lpanel_agent::retire_firewall(&lpanel_agent::fs_root::FsRoot::from_env()?).await?;
            return Ok(());
        }
        Some(action) if action == "restore-firewall" => {
            lpanel_agent::restore_firewall(&lpanel_agent::fs_root::FsRoot::from_env()?).await?;
            return Ok(());
        }
        Some(action) if action == "gate-mysql-listener" => {
            lpanel_agent::gate_mysql_listener(&lpanel_agent::fs_root::FsRoot::from_env()?).await?;
            return Ok(());
        }
        Some(action) if action == "recover-mail-on-start" => {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            lpanel_agent::config_txn::recover_mail_on_start(&fs).await?;
            return Ok(());
        }
        Some(action) if action == "git-worker" => {
            lpanel_agent::git::run_worker(env::args().skip(2))?;
            return Ok(());
        }
        Some(action) if action == "git-exec" => {
            return Err(lpanel_agent::git::exec_git(env::args_os().skip(2)).into());
        }
        Some(action) if action == "recover-smtp-policy-on-start" => {
            let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
            lpanel_agent::config_txn::recover_smtp_policy_on_start(
                &fs,
                &lpanel_agent::command::RealRunner,
            )
            .await?;
            lpanel_agent::config_txn::recover_mail_on_start(&fs).await?;
            return Ok(());
        }
        Some(action) if action == "backup-worker" => {
            let mut args = env::args().skip(2);
            let action = args
                .next()
                .ok_or_else(|| io::Error::other("missing backup action"))?;
            lpanel_agent::run_backup_worker(&action, &args.collect::<Vec<_>>())?;
            return Ok(());
        }
        Some(action) if action == "appinstall-cron" => {
            lpanel_agent::run_appinstall_cron(lpanel_agent::fs_root::FsRoot::from_env()?).await?;
            return Ok(());
        }
        _ => (),
    }

    let socket = env::var_os("LPANEL_AGENT_SOCKET").unwrap_or_else(|| DEFAULT_SOCKET.into());
    let path = Path::new(&socket);
    let allowed_user = match env::var("LPANEL_ALLOWED_USER") {
        Ok(user) => user,
        Err(env::VarError::NotPresent) => DEFAULT_ALLOWED_USER.to_owned(),
        Err(error) => return Err(error.into()),
    };
    let user = User::from_name(&allowed_user)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("agent user {allowed_user:?} does not exist"),
        )
    })?;

    let fs = lpanel_agent::fs_root::FsRoot::from_env()?;
    let _state_lock = fs.lock_agent_state()?;
    lpanel_agent::restore_smtp_network(&fs).await?;
    let backup_fs = fs.clone();
    if let Err(error) =
        tokio::task::spawn_blocking(move || lpanel_agent::cleanup_backup_staging(&backup_fs))
            .await?
    {
        tracing::warn!(%error, "could not clean interrupted backup staging");
    }
    if let Err(error) = lpanel_agent::cleanup_backup_database_staging(&fs).await {
        tracing::warn!(error = %error.message, "could not clean interrupted backup database");
    }
    if let Err(error) = lpanel_agent::recover_pending_replacement(&fs) {
        tracing::error!(reason = %error.message, "could not recover interrupted license replacement");
    }
    let health = lpanel_agent::config_txn::RecoveryHealth::recover_at_startup(
        &fs,
        &lpanel_agent::command::RealRunner,
    )
    .await;
    if health.is_degraded().await {
        tracing::warn!(
            "serving with degraded recovery health; inspect system.info health.recovery_errors"
        );
    }

    lpanel_agent::ssh::recover_component(&fs).await;
    let listener = bind_socket(path, user.gid.as_raw()).await?;
    tracing::info!(socket = %path.display(), allowed_uid = user.uid.as_raw(), "listening on agent socket");
    lpanel_agent::serve_with_recovery(listener, user.uid.as_raw(), health).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::unistd::{getegid, geteuid};

    #[tokio::test]
    async fn rejects_socket_below_a_writable_ancestor_before_removing_it() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("agent.sock");
        drop(UnixListener::bind(&path).unwrap());

        let error = bind_socket(&path, getegid().as_raw()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "untrusted agent socket directory: /tmp");
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_socket());
    }

    #[test]
    fn rejects_relative_paths_parent_traversal_and_symlinked_directories() {
        for path in ["agent.sock", "/run/../run/agent.sock", "/run/agent.sock/."] {
            let error = validate_socket_path(Path::new(path)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let error = validate_socket_path(Path::new("/proc/self/agent.sock")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "untrusted agent socket directory: /proc/self"
        );
    }

    #[tokio::test]
    async fn binds_a_trusted_custom_socket_with_required_access() {
        if !geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir_in("/run").unwrap();
        let path = dir.path().join("agent.sock");
        let gid = 12345;

        let listener = bind_socket(&path, gid).await.unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o777),
            (0, gid, 0o660)
        );
        UnixStream::connect(&path).await.unwrap();

        drop(listener);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        let error = bind_socket(&path, gid).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        bind_socket(&path, gid).await.unwrap();
    }
}
