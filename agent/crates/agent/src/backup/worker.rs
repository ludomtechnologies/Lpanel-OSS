use std::{
    fs::{File, Permissions},
    io::{self, BufRead, Read, Write},
    os::{
        linux::fs::MetadataExt,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    process::{Command, Stdio},
};

use lpanel_proto::validate;
use nix::{
    sys::{
        prctl,
        stat::{Mode, umask},
    },
    unistd::{Gid, Uid, getegid, geteuid, getuid, setgroups, setresgid, setresuid},
};
use rustix::fs::{MemfdFlags, memfd_create};
use zeroize::Zeroizing;

use super::files;
use crate::{
    database::Provider,
    files::{ACCOUNT_FILE_ACCESS, ACCOUNT_FILE_READ, confine},
    fs_root::directory_path,
};

pub(super) fn run(action: &str, args: &[String]) -> io::Result<()> {
    let args = if matches!(
        action,
        "copy-cpanel-mail" | "publish-cpanel-mail" | "clean-cpanel-mail"
    ) {
        let ([uid, gid], args) = args
            .split_first_chunk()
            .ok_or_else(|| io::Error::other("missing cPanel mail worker identity"))?;
        drop_mail_privileges(uid, gid)?;
        args
    } else {
        args
    };
    if geteuid().is_root() || geteuid() != getuid() {
        return Err(io::Error::other(
            "backup worker requires an unprivileged account",
        ));
    }
    prctl::set_dumpable(false)?;
    match (action, args) {
        ("save-files" | "save-site-copy-files", []) => {
            let home = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            confine([(&home, ACCOUNT_FILE_READ)])?;
            if action == "save-site-copy-files" {
                files::archive_site_copy(&home, io::stdout().lock())
            } else {
                files::archive(&home, io::stdout().lock())
            }
        }
        ("prepare-files", [limit]) => {
            let limit = limit
                .parse()
                .map_err(|_| io::Error::other("invalid file restore entry limit"))?;
            let stage = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            confine([(&stage, ACCOUNT_FILE_ACCESS | landlock::AccessFs::MakeSym)])?;
            files::prepare(&stage, io::stdin().lock(), limit)
        }
        ("publish-files", []) => {
            let home = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            let stage = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            confine([
                (&home, ACCOUNT_FILE_ACCESS | landlock::AccessFs::MakeSym),
                (&stage, ACCOUNT_FILE_ACCESS | landlock::AccessFs::MakeSym),
            ])?;
            files::apply(&home, &stage)
        }
        ("prepare-cpanel", [limit, timeout]) => {
            let limit = limit
                .parse()
                .map_err(|_| io::Error::other("invalid cPanel entry limit"))?;
            let stage = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            let input = File::from(rustix::io::dup(io::stdin())?);
            confine([(&stage, ACCOUNT_FILE_ACCESS | landlock::AccessFs::MakeSym)])?;
            super::cpanel::prepare_worker(&stage, &input, limit, worker_timeout(timeout)?)
        }
        ("check-cpanel" | "publish-cpanel", [timeout]) => {
            let home = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            let stage = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            let access = ACCOUNT_FILE_ACCESS | landlock::AccessFs::MakeSym;
            confine([(&home, access), (&stage, access)])?;
            super::cpanel::publish_worker(
                &home,
                &stage,
                action == "check-cpanel",
                worker_timeout(timeout)?,
            )
        }
        ("copy-cpanel-mail", [domain, digest, targets, timeout]) => {
            let targets = serde_json::from_str::<Vec<_>>(targets)
                .map_err(|_| io::Error::other("invalid cPanel mailbox targets"))?;
            let project = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            let source = File::from(rustix::io::dup(io::stdin())?);
            confine([(&project, ACCOUNT_FILE_ACCESS)])?;
            super::cpanel::copy_mail_worker(
                &source,
                &project,
                domain,
                digest,
                &targets,
                worker_timeout(timeout)?,
            )
        }
        ("publish-cpanel-mail" | "clean-cpanel-mail", [ids, detail]) => {
            let ids = serde_json::from_str::<Vec<String>>(ids)
                .map_err(|_| io::Error::other("invalid cPanel mailbox IDs"))?;
            let project = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            confine([(&project, ACCOUNT_FILE_ACCESS)])?;
            if action == "publish-cpanel-mail" {
                super::cpanel::publish_mail_worker(&project, detail, &ids)
            } else {
                super::cpanel::clean_mail_worker(&project, &ids, worker_timeout(detail)?)
            }
        }
        ("copy-wordpress", []) => {
            let source = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            let stage = files::check_home(File::from(rustix::io::dup(io::stdout())?))?;
            confine([(&source, ACCOUNT_FILE_READ), (&stage, ACCOUNT_FILE_ACCESS)])?;
            crate::files::copy_wordpress(&source, &stage)
        }
        ("copy-site" | "copy-site-wordpress", [limit]) => {
            let limit = limit
                .parse()
                .map_err(|_| io::Error::other("invalid site copy size"))?;
            let source = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            // The agent sets the working directory to the payload under its
            // root-owned workspace. Keep stdout available for the byte count.
            let stage = files::open_home(std::path::Path::new("."))?;
            confine([
                (&source, ACCOUNT_FILE_READ),
                (&stage, ACCOUNT_FILE_ACCESS | landlock::AccessFs::MakeSym),
            ])?;
            let bytes =
                crate::files::copy_site(&source, &stage, limit, action == "copy-site-wordpress")?;
            io::stdout().lock().write_all(&bytes.to_le_bytes())
        }
        ("rewrite-site-config", []) => {
            let live = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            let stage = files::open_home(std::path::Path::new("."))?;
            crate::appinstall::site_copy::config::worker(&live, &stage)
        }
        ("verify-site-application", args) => {
            let stage = files::open_home(std::path::Path::new("."))?;
            crate::appinstall::site_copy::config::verify_worker(&stage, args)
        }
        ("sync-site-copy", [kind]) if matches!(kind.as_str(), "static" | "application") => {
            let stage = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            confine([(&stage, ACCOUNT_FILE_READ)])?;
            crate::files::sync_site_copy_tree(&stage, kind == "static")
        }
        ("fingerprint-wordpress", []) => {
            let source = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            confine([(&source, ACCOUNT_FILE_READ)])?;
            io::stdout()
                .lock()
                .write_all(crate::files::fingerprint_wordpress(&source)?.as_ref())
        }
        ("fingerprint-site-copy", [kind]) if matches!(kind.as_str(), "backup" | "tree") => {
            let source = files::check_home(File::from(rustix::io::dup(io::stdin())?))?;
            confine([(&source, ACCOUNT_FILE_READ)])?;
            io::stdout()
                .lock()
                .write_all(crate::files::fingerprint_site_copy(&source, kind == "backup")?.as_ref())
        }
        ("stage-database" | "stage-cpanel-database", [provider, socket, schema]) => {
            let provider = Provider::from_name(provider)
                .ok_or_else(|| io::Error::other("invalid MySQL provider"))?;
            stage_database(provider, socket, schema, action == "stage-cpanel-database")
        }
        _ => Err(io::Error::other("invalid backup worker command")),
    }
}

fn drop_mail_privileges(uid: &str, gid: &str) -> io::Result<()> {
    let worker_id = |value: &str| {
        value
            .parse::<u32>()
            .ok()
            .filter(|id| *id >= 1000 && !matches!(*id, 65534 | 65535 | u32::MAX))
            .ok_or_else(|| io::Error::other("invalid cPanel mail worker identity"))
    };
    let uid = Uid::from_raw(worker_id(uid)?);
    let gid = Gid::from_raw(worker_id(gid)?);
    if !geteuid().is_root() {
        return Err(io::Error::other(
            "cPanel mail worker must be started by the agent",
        ));
    }
    // Drop IDs in this process so the archive and workspace descriptors
    // never pass through an exec under a tenant identity.
    prctl::set_dumpable(false)?;
    setgroups(&[])?;
    setresgid(gid, gid, gid)?;
    setresuid(uid, uid, uid)?;
    prctl::set_dumpable(false)?;
    prctl::set_no_new_privs()?;
    umask(Mode::from_bits_truncate(0o077));
    let workspace = File::from(rustix::io::dup(io::stdout())?);
    let workspace = files::check_home(workspace)?;
    if workspace.metadata()?.st_gid() != getegid().as_raw() {
        return Err(io::Error::other("unexpected cPanel mail workspace group"));
    }
    Ok(())
}

fn worker_timeout(value: &str) -> io::Result<std::time::Duration> {
    let seconds = value
        .parse::<u64>()
        .ok()
        .filter(|value| (1..=300).contains(value))
        .ok_or_else(|| io::Error::other("invalid cPanel worker deadline"))?;
    Ok(std::time::Duration::from_secs(seconds))
}

fn stage_database(provider: Provider, socket: &str, schema: &str, cpanel: bool) -> io::Result<()> {
    let mut password = Zeroizing::new(String::new());
    io::stdin().take(129).read_to_string(&mut password)?;
    let options = database_options(&password)?;
    drop(password);
    let sql = File::from(rustix::io::dup(io::stdout())?);
    if !sql.metadata()?.is_file() || sql.metadata()?.st_size() == 0 {
        return Err(io::Error::other("database dump is empty"));
    }
    Err(
        stage_database_command(provider, socket, schema, &options, cpanel)
            .stdin(Stdio::from(sql))
            .stdout(Stdio::null())
            .exec(),
    )
}

fn stage_database_command(
    provider: Provider,
    socket: &str,
    schema: &str,
    options: &File,
    cpanel: bool,
) -> Command {
    let (client, client_options) = provider.client();
    let mut command = Command::new(client);
    command
        .env_clear()
        .arg(format!(
            "--defaults-file={}",
            directory_path(options).display()
        ))
        .args(client_options)
        .args([
            "--protocol=SOCKET",
            "--binary-mode",
            "--local-infile=0",
            "--skip-reconnect",
            "--batch",
            "--default-character-set=utf8mb4",
        ])
        .arg(if cpanel {
            "--init-command=SET SESSION lock_wait_timeout=5, time_zone='+00:00', autocommit=1, innodb_strict_mode=1, default_storage_engine=InnoDB, sql_mode='STRICT_ALL_TABLES,NO_AUTO_VALUE_ON_ZERO,NO_ENGINE_SUBSTITUTION'"
        } else {
            "--init-command=SET SESSION lock_wait_timeout=5, default_storage_engine=InnoDB, sql_mode='NO_AUTO_VALUE_ON_ZERO,NO_ENGINE_SUBSTITUTION'"
        })
        .arg(format!("--socket={socket}"))
        .arg(format!("--user={schema}"))
        .args(["--", schema]);
    command
}

// mariadb-dump emits location and index options from SHOW CREATE TABLE.
// Keep staging tables and their indexes inside the quota directory. Treat
// executable comments as SQL, and quoted values as data.
pub(crate) fn verify_database_dump(input: impl BufRead) -> io::Result<()> {
    match database_restore_reason(input)? {
        Some(reason) => Err(io::Error::new(io::ErrorKind::InvalidData, reason)),
        None => Ok(()),
    }
}

pub(super) fn database_restore_reason(mut input: impl BufRead) -> io::Result<Option<&'static str>> {
    const MAX_LINE: u64 = 16 * 1024 * 1024;
    const UNSUPPORTED: &str = "the dump contains SQL options unsupported by bounded staging";
    let mut line = Vec::new();
    let mut quote = None;
    let mut comment = false;
    loop {
        line.clear();
        if input
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        if line.len() as u64 > MAX_LINE || line.contains(&0) {
            return Ok(Some(
                "the dump contains a line that exceeds the staging limit or contains a NUL byte",
            ));
        }
        let mut remaining = line.as_slice();
        while let Some((&byte, rest)) = remaining.split_first() {
            remaining = rest;
            if let Some(delimiter) = quote {
                if byte == delimiter {
                    if rest.first() == Some(&delimiter) {
                        remaining = &rest[1..];
                    } else {
                        quote = None;
                    }
                } else if byte == b'\\' && delimiter != b'`' && !rest.is_empty() {
                    remaining = &rest[1..];
                }
            } else if comment {
                if byte == b'*' && rest.first() == Some(&b'/') {
                    remaining = &rest[1..];
                    comment = false;
                }
            } else if matches!(byte, b'\'' | b'"' | b'`') {
                quote = Some(byte);
            } else if byte == b'#'
                || (byte == b'-'
                    && rest.starts_with(b"-")
                    && rest.get(1).is_none_or(u8::is_ascii_whitespace))
            {
                break;
            } else if byte == b'/' && rest.starts_with(b"*") {
                if let Some(body) = rest
                    .strip_prefix(b"*!")
                    .or_else(|| rest.strip_prefix(b"*M!"))
                {
                    let version = body.iter().take_while(|byte| byte.is_ascii_digit()).count();
                    remaining = body[version..].trim_ascii_start();
                } else {
                    remaining = &rest[1..];
                    comment = true;
                }
            } else if word_byte(byte) {
                let len = rest.iter().take_while(|&&byte| word_byte(byte)).count();
                let token = &rest[..len];
                let next = &rest[len..];
                if byte.eq_ignore_ascii_case(&b'E') && token.eq_ignore_ascii_case(b"NGINE") {
                    let Some(engine) = next.trim_ascii_start().strip_prefix(b"=") else {
                        return Ok(Some(UNSUPPORTED));
                    };
                    let engine = engine.trim_ascii_start();
                    let end = engine.iter().take_while(|&&byte| word_byte(byte)).count();
                    if !engine[..end].eq_ignore_ascii_case(b"InnoDB") {
                        return Ok(Some("the dump contains tables that do not use InnoDB"));
                    }
                    remaining = &engine[end..];
                    continue;
                }
                if byte.eq_ignore_ascii_case(&b'D') && token.eq_ignore_ascii_case(b"ELIMITER") {
                    return Ok(Some(
                        "the dump contains triggers, routines, events, or other SQL requiring a custom delimiter",
                    ));
                }
                if byte.eq_ignore_ascii_case(&b'R') && token.eq_ignore_ascii_case(b"EFERENCES") {
                    return Ok(Some("the dump contains foreign keys"));
                }
                if [
                    &b"DIRECTORY"[..],
                    b"TABLESPACE",
                    b"PARTITION",
                    b"FULLTEXT",
                    b"SPATIAL",
                    b"PREPARE",
                    b"EXECUTE",
                ]
                .iter()
                .any(|word| {
                    byte.eq_ignore_ascii_case(&word[0]) && token.eq_ignore_ascii_case(&word[1..])
                }) {
                    return Ok(Some(UNSUPPORTED));
                }
                remaining = next;
            }
        }
    }
    if quote.is_some() || comment {
        return Ok(Some(
            "the dump contains an unterminated SQL quote or comment",
        ));
    }
    Ok(None)
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}

fn database_options(password: &str) -> io::Result<File> {
    validate::db_password(password).map_err(|error| io::Error::other(error.message))?;
    // Keep the credential in memory across exec so MariaDB can read it while
    // stdin carries SQL. MariaDB ignores world-writable option files.
    let mut options = File::from(memfd_create("mariadb-options", MemfdFlags::empty())?);
    options.set_permissions(Permissions::from_mode(0o600))?;
    writeln!(&mut options, "[client]\npassword=\"{password}\"")?;
    Ok(options)
}

#[cfg(test)]
#[test]
fn restore_credentials_use_a_private_options_file() {
    let options = database_options(" test backup # password ").unwrap();
    assert_eq!(options.metadata().unwrap().st_mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(directory_path(&options)).unwrap(),
        "[client]\npassword=\" test backup # password \"\n"
    );
    assert!(database_options("invalid\nbackup password").is_err());
}

#[test]
fn restore_clients_use_the_staging_identity_and_disable_local_file_import() {
    const PASSWORD: &str = "a-test-backup-password";
    let options = database_options(PASSWORD).unwrap();
    for (provider, expected) in [
        (Provider::MariaDb, "/usr/bin/mariadb"),
        (Provider::Percona, "/usr/bin/mysql"),
    ] {
        let command = stage_database_command(
            provider,
            crate::database::SOCKET,
            "lpanelr2stage1000",
            &options,
            false,
        );
        assert_eq!(command.get_program(), expected);
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert!(args[0].starts_with("--defaults-file=/proc/self/fd/"));
        assert_eq!(
            args.contains(&"--no-login-paths"),
            provider == Provider::Percona
        );
        assert!(args.contains(&"--binary-mode"));
        assert!(args.contains(&"--local-infile=0"));
        assert!(args.contains(&"--skip-reconnect"));
        assert_eq!(
            &args[args.len() - 3..],
            ["--user=lpanelr2stage1000", "--", "lpanelr2stage1000"]
        );
        assert!(args.iter().all(|arg| !arg.contains(PASSWORD)));
    }
}

#[cfg(test)]
#[test]
fn staging_rejects_external_storage_and_index_options_before_import() {
    let ordinary = b"CREATE TABLE `directory` (`id` INT) ENGINE=InnoDB;\nINSERT INTO `directory` VALUES ('DATA DIRECTORY it\\\'s text');\n";
    verify_database_dump(&ordinary[..]).unwrap();
    for option in [
        &b"DATA /* ignored */ DIRECTORY='/tmp'"[..],
        b"/*!50100 TABLESPACE external */",
        b"/*!50100TABLESPACE external */",
        b"/*M!100100 FULLTEXT INDEX ft (body) */",
        b"PARTITION BY HASH (id)",
        b"DELIMITER ;;",
        b"ENGINE=Aria",
    ] {
        assert!(verify_database_dump(option).is_err());
    }
}
