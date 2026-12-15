//! Host-wide outbound delivery, independent of hosted domains.
use std::{fs::Metadata, os::unix::fs::MetadataExt, time::Duration};

use lpanel_proto::validate::MailRelay;

use super::*;

pub(crate) const BEGIN: &str = "# BEGIN LPANEL OUTBOUND RELAY";
const END: &str = "# END LPANEL OUTBOUND RELAY";
pub(crate) const MAP: &str = "/etc/postfix/lpanel_relay_sasl";
pub(crate) const HASH: &str = "/etc/postfix/lpanel_relay_sasl.db";
pub(crate) const LMDB: &str = "/etc/postfix/lpanel_relay_sasl.lmdb";
pub(crate) const MAP_SENTINEL: char = 'X';
const CONFIG_LIMIT: u64 = 1024 * 1024;

#[derive(Default)]
pub(crate) struct RelayConfig {
    pub(crate) unmanaged: bool,
    pub(crate) unmanaged_relayhost: bool,
    pub(crate) without_relay: String,
    pub(crate) relayhost: Option<String>,
    pub(crate) map_type: Option<&'static str>,
    pub(crate) padded: bool,
}

fn relay_setting(key: &str) -> bool {
    matches!(
        key,
        "relayhost" | "smtp_tls_security_level" | "smtp_tls_wrappermode"
    ) || key.starts_with("smtp_sasl_")
}

pub(crate) fn parse_config(config: &str, adopt: bool) -> Result<RelayConfig, ResponseError> {
    let mut view = RelayConfig::default();
    let mut block = None;
    let mut relay_seen = false;
    let mut skip_continuation = false;
    let mut relayhost_continuation = false;
    for line in config.split_inclusive('\n') {
        let marker = line.trim_end();
        if let Some(name) = marker.strip_prefix("# BEGIN LPANEL ") {
            if block.replace(name).is_some() || (marker == BEGIN && relay_seen) {
                return Err(conflict("Invalid LUDOM PANEL block in Postfix main.cf."));
            }
            relay_seen |= marker == BEGIN;
            skip_continuation = false;
            relayhost_continuation = false;
            if marker == BEGIN {
                continue;
            }
        } else if let Some(name) = marker.strip_prefix("# END LPANEL ") {
            if block == Some(name) {
                block = None;
            } else if marker == END {
                return Err(conflict("Invalid outbound relay block in Postfix main.cf."));
            }
            skip_continuation = false;
            relayhost_continuation = false;
            if marker == END {
                continue;
            }
        }
        let managed = block == Some("OUTBOUND RELAY");
        let setting = if !line.starts_with(char::is_whitespace) && !line.starts_with('#') {
            line.split_once('=')
                .map(|(key, value)| (key.trim_end(), value.trim()))
        } else {
            None
        };
        if managed {
            match setting {
                Some(("relayhost", value)) => view.relayhost = Some(value.to_owned()),
                Some(("smtp_sasl_password_maps", value)) => {
                    for backend in ["hash", "lmdb"] {
                        if value == map_spec(backend, Path::new(MAP), false, true) {
                            view.map_type = Some(backend);
                        } else if value == map_spec(backend, Path::new(MAP), true, true) {
                            view.map_type = Some(backend);
                            view.padded = true;
                        }
                    }
                }
                _ => (),
            }
            continue;
        }
        if let Some((key, value)) = setting {
            skip_continuation = block.is_none() && relay_setting(key);
            view.unmanaged |= skip_continuation;
            relayhost_continuation = skip_continuation && key == "relayhost";
            view.unmanaged_relayhost |= relayhost_continuation && !value.is_empty();
            if adopt && skip_continuation {
                continue;
            }
        } else if skip_continuation
            && !line.trim().is_empty()
            && !line.trim_start().starts_with('#')
        {
            if line.starts_with(char::is_whitespace) {
                view.unmanaged_relayhost |= relayhost_continuation;
                if adopt {
                    continue;
                }
            } else {
                skip_continuation = false;
                relayhost_continuation = false;
            }
        }
        view.without_relay.push_str(line);
    }
    if block == Some("OUTBOUND RELAY") || (relay_seen && view.relayhost.is_none()) {
        return Err(conflict("Invalid outbound relay block in Postfix main.cf."));
    }
    Ok(view)
}

pub(crate) fn config(fs: &FsRoot) -> Result<String, ResponseError> {
    read_file(fs, POSTFIX, CONFIG_LIMIT).map_err(file_error)
}

pub(crate) fn map_spec(backend: &str, path: &Path, padded: bool, main_cf: bool) -> String {
    let table = format!("{backend}:{}", path.display());
    if !padded {
        return table;
    }
    // postmap trims trailing ASCII whitespace from a source value. Keep a
    // sentinel after it and remove the sentinel with Postfix's regexp map.
    // main.cf expands dollar signs before opening the map. postmap -q takes
    // the same map specification without that parameter expansion.
    let dollar = if main_cf { "$$" } else { "$" };
    format!("pipemap:{{{table},regexp:{{{{/^(.*){MAP_SENTINEL}{dollar}/ {dollar}1}}}}}}")
}

pub(crate) fn map_path(backend: &str) -> &'static str {
    if backend == "lmdb" { LMDB } else { HASH }
}

pub(crate) fn owner() -> Owner {
    root_owner()
}

pub(crate) fn private_map(metadata: &Metadata) -> bool {
    let owner = owner();
    metadata.mode() & 0o7777 == 0o600 && metadata.uid() == owner.uid && metadata.gid() == owner.gid
}

pub(crate) fn map_permissions(fs: &FsRoot, path: &Path) -> io::Result<bool> {
    match fs.open_trusted_file(path, 0o077) {
        Ok(file) => Ok(private_map(&file.metadata()?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn credential(
    fs: &FsRoot,
    relayhost: &str,
    padded: bool,
) -> Result<Option<Zeroizing<String>>, ResponseError> {
    let path = Path::new(MAP);
    let mut source = Zeroizing::new(String::new());
    let file = match fs.open_trusted_file(path, 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(file_error(error)),
    };
    if !private_map(&file.metadata().map_err(file_error)?) {
        return Err(internal(
            "Invalid outbound relay credential file permissions.",
        ));
    }
    file.take(2049)
        .read_to_string(&mut source)
        .map_err(file_error)?;
    let prefix = format!("{relayhost} ");
    let entry = source
        .strip_suffix('\n')
        .and_then(|line| line.strip_prefix(&prefix))
        .and_then(|line| {
            if padded {
                line.strip_suffix(MAP_SENTINEL)
            } else {
                Some(line)
            }
        });
    Ok(entry
        .filter(|line| {
            line.split_once(':').is_some_and(|(user, secret)| {
                !user.is_empty() && !secret.is_empty() && !line.contains(['\r', '\n', '\0'])
            })
        })
        .map(|line| Zeroizing::new(line.to_owned())))
}

fn show(fs: &FsRoot) -> Result<Value, ResponseError> {
    let existing = config(fs)?;
    let view = parse_config(&existing, false)?;
    let mut result = json!({
        "enabled": view.relayhost.is_some(),
        "unmanaged_relay_detected": view.unmanaged,
        "unmanaged_relayhost": view.unmanaged_relayhost,
        "host": null,
        "port": 587,
        "username": null,
        "password_set": false,
    });
    if let Some(target) = view.relayhost {
        let (host, port) = target
            .strip_prefix('[')
            .and_then(|target| target.rsplit_once("]:"))
            .ok_or_else(|| conflict("Invalid managed outbound relay destination."))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| conflict("Invalid managed outbound relay port."))?;
        result["host"] = json!(validate::relay_host(host)?);
        result["port"] = json!(port);
        if let Some(entry) = credential(fs, &target, view.padded)?
            && let Some((user, _)) = entry.split_once(':')
        {
            result["username"] = json!(user);
            result["password_set"] = json!(true);
        }
    }
    Ok(result)
}

pub(crate) struct RelayInput {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    pub adopt_existing: bool,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let action = validate::mail_relay_params(params)?;
    if let MailRelay::Test { to } = action {
        return test_delivery(ops, &to, deadline).await;
    }
    let _guard = if matches!(action, MailRelay::Show) {
        ConfigGuard::acquire_settled(&ops.fs, deadline).await
    } else {
        ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery).await
    }
    .map_err(config_error)?;
    match action {
        MailRelay::Set {
            host,
            port,
            username,
            password,
            adopt_existing,
        } => {
            crate::config_txn::outbound_relay::set(
                &ops.fs,
                ops.runner.as_ref(),
                RelayInput {
                    host,
                    port,
                    username,
                    password: password.map(Zeroizing::new),
                    adopt_existing,
                },
                deadline,
            )
            .await?;
        }
        MailRelay::Disable => {
            crate::config_txn::outbound_relay::disable(&ops.fs, ops.runner.as_ref(), deadline)
                .await?;
        }
        _ => (),
    }
    show(&ops.fs)
}

async fn test_delivery(
    ops: &Operations,
    to: &str,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| internal("Could not generate a test message ID."))?;
    let token = data_encoding::HEXLOWER.encode(&nonce);
    let message_id = format!("lpanel-relay-{token}@lpanel.invalid");
    let sender = env::var("LPANEL_SMTP_FROM")
        .ok()
        .filter(|value| validate::relay_address(value));
    let from = sender.as_deref().unwrap_or("postmaster");
    let message = format!(
        "From: {from}\nTo: {to}\nMessage-ID: <{message_id}>\nSubject: LUDOM PANEL email delivery test\n\nThis is a test message from LUDOM PANEL.\n"
    );
    let mut command = Command::new("/usr/sbin/sendmail", Duration::from_secs(5))
        .clear_environment()
        .input(Zeroizing::new(message.into_bytes()))
        .args(["-i"]);
    if let Some(from) = &sender {
        command = command.args(["-f", from]);
    }
    let command = command.args(["--", to]);
    if !timeout_at(deadline, ops.runner.run(&command))
        .await
        .is_ok_and(|result| result.is_ok_and(|output| output.status.success()))
    {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Postfix could not queue the test email.",
        ));
    }
    tracking::relay_delivery(
        ops,
        &message_id,
        to,
        deadline.min(Instant::now() + Duration::from_secs(29)),
    )
    .await
}
