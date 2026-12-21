use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use lpanel_proto::{ResponseError, validate};
use nix::fcntl::{OFlag, openat};
use nix::sys::stat::Mode;
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use super::{Update, fs_error, update_conflict, wp, wp_command};
use crate::{
    appinstall::{ScopedCommand, env_arg},
    database::Provider,
    fs_root::{FsRoot, Owner, appinstall::Workspace},
};

const OPTIONS: &str = "wordpress-db-options";
const DUMP_DIRECTORY: &str = "/var/lib/lpanel-agent/wordpress-dumps";
const RETENTION: Duration = Duration::from_secs(7 * 86400);
const DUMP_LIMIT: u64 = 512 * 1024 * 1024;

pub(super) const PREFLIGHT: &str = r#"
if (is_multisite()) {
    echo '{"multisite":true}';
    return;
}
global $wpdb;
if (file_exists(WP_CONTENT_DIR . '/db.php')) {
    WP_CLI::error('A dedicated local WordPress database is required.');
}
if ((int) get_option('core_updater.lock', 0) > time() - 15 * MINUTE_IN_SECONDS) {
    WP_CLI::error('A WordPress core update is already running.');
}

// Refuse a shared or non-transactional database. The backup must be able
// to restore an exact schema without discarding another application's data.
$tables = $wpdb->get_results('SHOW FULL TABLES', ARRAY_N);
if (!$tables || $wpdb->last_error) {
    WP_CLI::error('Could not inspect the WordPress database.');
}
foreach ($tables as [$name, $type]) {
    if ($type !== 'BASE TABLE' || !str_starts_with($name, $wpdb->prefix)
        || (str_ends_with($name, '_options') && $name !== $wpdb->options)) {
        WP_CLI::error('A dedicated local WordPress database is required.');
    }
}
foreach (['TRIGGERS', 'ROUTINES', 'EVENTS'] as $kind) {
    $column = $kind === 'ROUTINES' ? 'ROUTINE_SCHEMA' : ($kind === 'EVENTS' ? 'EVENT_SCHEMA' : 'TRIGGER_SCHEMA');
    $count = $wpdb->get_var("SELECT COUNT(*) FROM information_schema.$kind WHERE $column = DATABASE()");
    if ($count !== '0') {
        WP_CLI::error('Stored database objects are unsupported by the updater.');
    }
}
if ($wpdb->get_var("SELECT COUNT(*) FROM information_schema.TABLES
                   WHERE TABLE_SCHEMA = DATABASE() AND ENGINE <> 'InnoDB'") !== '0') {
    WP_CLI::error('Only transactional database tables are supported by the updater.');
}
$version = (int) $wpdb->get_var("SELECT option_value FROM {$wpdb->options} WHERE option_name = 'db_version'");
if ($version <= 0 || $version !== (int) $GLOBALS['wp_db_version']) {
    WP_CLI::error('The current WordPress database is not up to date.');
}
echo wp_json_encode([
    'name' => DB_NAME, 'user' => DB_USER, 'host' => DB_HOST,
    'prefix' => $wpdb->prefix, 'version' => $version,
    'password' => DB_PASSWORD,
]);
"#;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Backup {
    pub(super) name: String,
    pub(super) user: String,
    pub(super) host: String,
    pub(super) prefix: String,
    version: u64,
}

#[derive(Deserialize)]
pub(super) struct Login {
    #[serde(flatten)]
    pub(super) backup: Backup,
    #[serde(deserialize_with = "database_password")]
    pub(super) password: Zeroizing<String>,
}

fn database_password<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(decoder).map(Zeroizing::new)
}

impl Backup {
    pub(super) fn validate(&self, user: &str) -> Result<(), ResponseError> {
        validate::db_identifier(user, &self.name)?;
        validate::db_identifier(user, &self.user)?;
        if self.version == 0
            || self.prefix.is_empty()
            || self.prefix.len() > 56
            || !self
                .prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || self.host != "localhost" && validate::appinstall_private_ip(&self.host).is_none()
        {
            return Err(update_conflict(
                "Invalid WordPress database backup identity",
            ));
        }
        Ok(())
    }

    pub(super) fn migration_guard(&self) -> String {
        let name = &self.name;
        let user = &self.user;
        let host = &self.host;
        let prefix = &self.prefix;
        format!(
            "--exec=WP_CLI::add_hook('after_wp_load', static function () {{
                if (is_multisite() || DB_HOST !== '{host}' || DB_NAME !== '{name}' ||
                    DB_USER !== '{user}' || $GLOBALS['wpdb']->prefix !== '{prefix}' ||
                    file_exists(WP_CONTENT_DIR . '/db.php')) {{
                    WP_CLI::error('WordPress database changed before migration.');
                }}
            }});"
        )
    }

    pub(super) fn restore<'a>(
        &self,
        account: &str,
        workspace: &Workspace,
        owner: Owner,
        provider: Provider,
        dump: File,
    ) -> Result<ScopedCommand<'a>, ResponseError> {
        if !(1..=DUMP_LIMIT).contains(&dump.metadata().map_err(fs_error)?.len()) {
            return Err(update_conflict("Invalid WordPress database backup size"));
        }
        let mut command = self.client(account, workspace, owner, provider)?;
        command.input_file = Some(dump);
        Ok(command)
    }

    pub(super) fn verify<'a>(
        &self,
        account: &str,
        workspace: &Workspace,
        owner: Owner,
        provider: Provider,
    ) -> Result<ScopedCommand<'a>, ResponseError> {
        let mut command = self.client(account, workspace, owner, provider)?;
        command.argv.extend([
            "--batch".into(),
            "--skip-column-names".into(),
            "--execute".into(),
            format!(
                "SELECT option_value FROM `{}options` WHERE option_name = 'db_version'",
                self.prefix
            )
            .into(),
            self.name.clone().into(),
        ]);
        Ok(command)
    }

    pub(super) fn verify_restore(&self, stdout: &[u8]) -> Result<(), ResponseError> {
        if stdout.strip_suffix(b"\n") != Some(self.version.to_string().as_bytes()) {
            return Err(update_conflict(
                "WordPress database rollback could not be verified",
            ));
        }
        Ok(())
    }

    fn client<'a>(
        &self,
        account: &str,
        workspace: &Workspace,
        owner: Owner,
        provider: Provider,
    ) -> Result<ScopedCommand<'a>, ResponseError> {
        let options = workspace.path(OPTIONS).map_err(fs_error)?;
        let (program, flags) = provider.client();
        let mut argv = vec![program.into(), env_arg("--defaults-file=", &options)];
        argv.extend(flags.iter().copied().map(OsString::from));
        argv.extend(["--binary-mode".into(), "--skip-reconnect".into()]);
        Ok(wp_command(
            account,
            Path::new("/"),
            Path::new("/nonexistent"),
            owner,
            argv,
        ))
    }
}

impl Update<'_> {
    pub(super) async fn prepare_core_database(
        &mut self,
        workspace: &Workspace,
    ) -> Result<Backup, ResponseError> {
        let output = Zeroizing::new(
            self.run_wp(wp(["eval", PREFLIGHT, "--skip-plugins", "--skip-themes"]))
                .await?
                .stdout,
        );
        if output.as_slice() == b"{\"multisite\":true}" {
            return Err(update_conflict(
                "WordPress Multisite core updates are unsupported",
            ));
        }
        let Login { backup, password } = serde_json::from_slice(&output)
            .map_err(|_| update_conflict("Could not read the WordPress database configuration"))?;
        backup.validate(&self.app.user)?;
        if backup.host != "localhost" {
            return Err(update_conflict(
                "Core updates require a local WordPress database and PHP-FPM site.",
            ));
        }
        validate::db_password(&password)?;
        let options = Zeroizing::new(format!(
            "[client]\nuser={}\npassword=\"{}\"\nprotocol=socket\n",
            backup.user,
            password.as_str(),
        ));
        workspace
            .write_protected(OPTIONS, options.as_bytes(), self.site.owner.gid)
            .map_err(fs_error)?;
        Ok(backup)
    }

    pub(super) async fn backup_core_database(
        &mut self,
        workspace: &Workspace,
        backup: &Backup,
    ) -> Result<(), ResponseError> {
        let options = workspace.path(OPTIONS).map_err(fs_error)?;
        let fs = &self.ops.fs;
        let user = &self.app.user;
        let operation = self.record.home.clone();
        let export = dump_file(fs, user, &operation, "raw")?;
        let mut output = export.try_clone().map_err(fs_error)?;
        let (program, flags) = self.ops.mysql_provider.dump_client();
        let mut argv = vec![program.into(), env_arg("--defaults-file=", &options)];
        argv.extend(flags.iter().copied().map(OsString::from));
        argv.extend([
            "--single-transaction".into(),
            "--skip-lock-tables".into(),
            "--no-tablespaces".into(),
            "--skip-triggers".into(),
            "--hex-blob".into(),
            "--add-drop-database".into(),
            "--databases".into(),
            OsString::from(&backup.name),
        ]);
        let mut command = wp_command(
            &self.site.user,
            Path::new("/"),
            Path::new("/nonexistent"),
            self.site.owner,
            argv,
        );
        command.output = Some((output.try_clone().map_err(fs_error)?, DUMP_LIMIT));
        let exported = self.run_scoped(command).await;
        fs.remove_file(&dump_path(user, &operation, "raw"))
            .map_err(fs_error)?;
        exported?;

        // Only the export descriptor was writable by the site process.
        let mut dump = dump_file(fs, user, &operation, "sql")?;
        spawn_blocking(move || -> io::Result<()> {
            output.rewind()?;
            let copied = io::copy(&mut output.take(DUMP_LIMIT + 1), &mut dump)?;
            if !(1..=DUMP_LIMIT).contains(&copied) {
                return Err(io::Error::other("invalid WordPress database dump size"));
            }
            dump.sync_all()
        })
        .await
        .map_err(|error| fs_error(error.into()))?
        .map_err(fs_error)?;
        fs.durable_private_directory(&account_dumps(user))
            .and_then(|dir| dir.sync_all())
            .map_err(fs_error)?;
        Ok(())
    }
}

fn account_dumps(user: &str) -> PathBuf {
    Path::new(DUMP_DIRECTORY).join(user)
}

fn dump_path(user: &str, operation: &str, suffix: &str) -> PathBuf {
    account_dumps(user).join(format!("{operation}.{suffix}"))
}

fn dump_file(
    fs: &FsRoot,
    user: &str,
    operation: &str,
    suffix: &str,
) -> Result<File, ResponseError> {
    let directory = fs
        .durable_private_directory(&account_dumps(user))
        .map_err(fs_error)?;
    Ok(openat(
        &directory,
        format!("{operation}.{suffix}").as_str(),
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .map_err(|error| fs_error(error.into()))?
    .into())
}

pub(super) fn open_dump(
    fs: &FsRoot,
    user: &str,
    operation: &str,
    home: &Workspace,
) -> Result<File, ResponseError> {
    match fs.open_trusted_file(&dump_path(user, operation, "sql"), 0o077) {
        Ok(file) => Ok(file),
        // Pending journals created before dumps moved to the per-account area.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            File::open(home.root_path("wordpress-db-backup")).map_err(fs_error)
        }
        Err(error) => Err(fs_error(error)),
    }
}

pub(super) fn remove_dump(fs: &FsRoot, user: &str, operation: &str) -> Result<(), ResponseError> {
    for suffix in ["raw", "sql"] {
        if let Err(error) = fs.remove_file(&dump_path(user, operation, suffix))
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(fs_error(error));
        }
    }
    Ok(())
}

pub(super) fn sweep(fs: &FsRoot, now: SystemTime) -> Result<(), ResponseError> {
    let users = match fs.protected_names(Path::new(DUMP_DIRECTORY)) {
        Ok(users) => users,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    for user in users {
        let Some(user) = user
            .to_str()
            .filter(|user| validate::account_name(user).is_ok())
        else {
            continue;
        };
        let _lock = match super::schedule::lock_wordpress_update(fs, user) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(fs_error(error)),
        };
        let pending = super::UpdateRecord::load(fs, user)?;
        for name in fs.protected_names(&account_dumps(user)).map_err(fs_error)? {
            let Some((operation, suffix)) = name.to_str().and_then(|name| name.split_once('.'))
            else {
                continue;
            };
            if !crate::database::valid_operation_lock(operation)
                || !matches!(suffix, "raw" | "sql")
                || pending
                    .as_ref()
                    .is_some_and(|record| record.home == operation)
            {
                continue;
            }
            let path = dump_path(user, operation, suffix);
            let file = fs.open_trusted_file(&path, 0o077).map_err(fs_error)?;
            let modified = file
                .metadata()
                .and_then(|meta| meta.modified())
                .map_err(fs_error)?;
            if now
                .duration_since(modified)
                .is_ok_and(|age| age >= RETENTION)
            {
                fs.remove_file(&path).map_err(fs_error)?;
            }
        }
    }
    Ok(())
}
