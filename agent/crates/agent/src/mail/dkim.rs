use std::{fmt::Write, num::NonZeroU64, path::PathBuf};

use lpanel_proto::validate::{DkimAction, MailDkim, valid_dkim_selector};

use super::*;

pub(crate) const CONFIG: &str = "/etc/rspamd/override.d/dkim_signing.conf";
const KEYS: &str = "/etc/rspamd/lpanel-dkim";
const MARKER: &str = "# Managed by Lpanel mail spam policy\n";
const INDEX: &str = "# selectors: ";
const MAX_KEY_BYTES: u64 = 8192;

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    generation: NonZeroU64,
    selector: String,
}

type Selections = BTreeMap<String, Selection>;

fn key_path(selection: &Selection) -> String {
    format!("{KEYS}/{}/{}.pem", selection.generation, selection.selector)
}

pub(crate) fn is_key_path(path: &Path) -> bool {
    let Ok(path) = path.strip_prefix(KEYS) else {
        return false;
    };
    let Some((generation, file)) = path.to_str().and_then(|path| path.split_once('/')) else {
        return false;
    };
    generation
        .parse::<NonZeroU64>()
        .is_ok_and(|value| value.to_string() == generation)
        && file.strip_suffix(".pem").is_some_and(valid_dkim_selector)
}

fn read_config(fs: &FsRoot, skip_unmanaged: bool) -> Result<Selections, ResponseError> {
    match read_file(fs, CONFIG, MAX_STATE_BYTES) {
        Ok(config) if skip_unmanaged && !config.starts_with(MARKER) => Ok(Selections::new()),
        Ok(config) => {
            let index = config
                .strip_prefix(MARKER)
                .and_then(|rest| rest.strip_prefix(INDEX))
                .and_then(|rest| rest.split_once('\n'))
                .and_then(|(index, _)| serde_json::from_str::<Selections>(index).ok())
                .ok_or_else(|| {
                    conflict("an operator configuration occupies the DKIM config path")
                })?;
            if index.iter().any(|(domain, selection)| {
                validate::normalize_domain(domain).ok().as_ref() != Some(domain)
                    || !valid_dkim_selector(&selection.selector)
            }) || config != format!("{MARKER}{}", render(&index)?)
            {
                return Err(conflict("invalid managed DKIM signing configuration"));
            }
            Ok(index)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Selections::new()),
        Err(error) => Err(file_error(error)),
    }
}

fn render(selections: &Selections) -> Result<String, ResponseError> {
    let index =
        serde_json::to_string(selections).map_err(|_| internal("cannot encode DKIM selections"))?;
    let mut config = format!(
        "{INDEX}{index}\nenabled = true;\nsign_authenticated = true;\nsign_local = false;\n         sign_inbound = false;\nuse_domain = \"header\";\nuse_esld = false;\ntry_fallback = false;\n         # The mandatory Postfix submission milter authorizes both From and MAIL FROM.\n         allow_hdrfrom_mismatch = true;\nallow_hdrfrom_multiple = false;\n         allow_username_mismatch = true;\nuse_http_headers = false;\ndomain {{\n"
    );
    for (domain, selection) in selections {
        writeln!(
            config,
            "  \"{domain}\" {{ selector = \"{}\"; path = \"{}\"; }}",
            selection.selector,
            key_path(selection),
        )
        .map_err(|_| internal("could not render DKIM signing configuration"))?;
    }
    config.push_str("}\n");
    if config.len() + MARKER.len() > MAX_STATE_BYTES as usize {
        return Err(conflict("server DKIM signing configuration is full"));
    }
    Ok(config)
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = validate::mail_dkim_params(params, &ops.fs.system_path("/etc/passwd"), |key| {
        env::var(key)
    })?;
    if !hosting_enabled() {
        return Err(conflict("mail hosting is disabled on this server"));
    }
    let ops = ops.clone();
    tokio::spawn(async move { configure(&ops, input, deadline).await })
        .await
        .map_err(|_| internal("DKIM configuration worker failed"))?
}

pub(super) async fn configure(
    ops: &Operations,
    input: MailDkim,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let guard = Box::pin(ConfigGuard::acquire(
        fs,
        ops.runner.as_ref(),
        deadline,
        &ops.recovery,
    ))
    .await
    .map_err(config_error)?;
    site::require_site_owner(fs, &input.user, &input.domain, deadline)?;
    if tracking::published_generation(fs, &input.domain)? != Some(input.ownership_generation)
        || !read_state(fs)?.get(&input.domain).is_some_and(|entry| {
            entry.settings.user == input.user
                && entry.settings.site_id == input.site_id.get()
                && entry.settings.revision == input.revision.get()
                && !entry.settings.is_empty()
                && !entry.credentials_pending
        })
    {
        return Err(conflict("mail domain is not published for this owner"));
    }
    let active = matches!(input.action, DkimAction::Activate);
    if active && !spam::read_policy(fs)?.policy.enabled {
        return Ok(json!({"available": false}));
    }
    let selection = Selection {
        generation: input.ownership_generation,
        selector: input.selector,
    };
    if matches!(input.action, DkimAction::Status) {
        let active = read_config(fs, false)?.get(&input.domain) == Some(&selection);
        if active {
            verify_signing(
                fs,
                ops.runner.as_ref(),
                &input.domain,
                Some(&selection.selector),
                deadline,
            )
            .await
            .map_err(config_error)?;
        }
        return Ok(json!({"available": true, "active": active}));
    }
    let path = key_path(&selection);
    let (private, fresh) = match read_file(fs, &path, MAX_KEY_BYTES) {
        Ok(key) => (Zeroizing::new(key.into_bytes()), false),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && matches!(input.action, DkimAction::Prepare) =>
        {
            (
                openssl(
                    ops,
                    &[
                        "genpkey",
                        "-algorithm",
                        "RSA",
                        "-pkeyopt",
                        "rsa_keygen_bits:2048",
                    ],
                    None,
                    deadline,
                )
                .await?,
                true,
            )
        }
        Err(_) => return Err(internal("prepared DKIM signing key is unavailable")),
    };
    let public = public_key(ops, &private, deadline).await?;
    if active && input.public_key.as_deref() != Some(public.as_str()) {
        return Err(conflict(
            "prepared DKIM key does not match the published public key",
        ));
    }
    if fresh {
        let directory = format!("{KEYS}/{}", selection.generation);
        for directory in ["/etc/rspamd", KEYS, directory.as_str()] {
            fs.ensure_public_directory(Path::new(directory))
                .map_err(file_error)?;
        }
        check_deadline(deadline)?;
        fs.write_atomic(&path, private.as_slice(), 0o600, root_owner())
            .map_err(file_error)?;
    }
    if active {
        let mut selections = read_config(fs, false)?;
        if selections.get(&input.domain) == Some(&selection) {
            verify_signing(
                fs,
                ops.runner.as_ref(),
                &input.domain,
                Some(&selection.selector),
                deadline,
            )
            .await
            .map_err(config_error)?;
        } else {
            let passwd = read_file(fs, "/etc/passwd", MAX_STATE_BYTES).map_err(file_error)?;
            let (_, gid) = local_ids(&passwd, "_rspamd")?;
            let mut txn = ConfigTxn::new(fs.clone());
            txn.stage(
                &path,
                private.to_vec(),
                0o640,
                Owner {
                    gid,
                    ..root_owner()
                },
            )
            .map_err(file_error)?;
            let selector = selection.selector.clone();
            if let Some(old) = selections.insert(input.domain.clone(), selection) {
                txn.stage_removal(key_path(&old)).map_err(file_error)?;
            }
            Box::pin(spam::replace_dkim(
                ops,
                &guard,
                txn,
                Some(&render(&selections)?),
                (&input.domain, Some(&selector)),
                deadline,
            ))
            .await?;
        }
    }
    Ok(json!({"available": true, "public_key": public}))
}

pub(super) fn probe_identities(
    senders: BTreeMap<String, submission::Sender<'_>>,
    domain: &str,
) -> (String, String) {
    let mut local = None;
    for (address, sender) in senders {
        if address
            .rsplit_once('@')
            .is_some_and(|(_, name)| name == domain)
        {
            if sender
                .login
                .rsplit_once('@')
                .is_some_and(|(_, name)| name != domain)
            {
                return (sender.login, address);
            }
            local.get_or_insert((sender.login, address));
        }
    }
    local.unwrap_or_else(|| {
        let address = format!("lpanel-signing-probe@{domain}");
        (address.clone(), address)
    })
}

pub(crate) async fn verify_signing(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    domain: &str,
    selector: Option<&str>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let identities = match read_file(fs, submission::ACTIVE, MAX_STATE_BYTES) {
        Ok(identities) => identities,
        Err(error) if error.kind() == io::ErrorKind::NotFound => "{}".into(),
        Err(_) => return Err(ConfigError::PostfixRoutesUnconfirmed),
    };
    let senders =
        serde_json::from_str(&identities).map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
    let (login, from) = probe_identities(senders, domain);
    let command = Command::new("/usr/sbin/runuser", SERVICE_TIMEOUT)
        .args(["-u", "postfix", "--", "/usr/bin/python3", "-I", "-"])
        .args([format!("/var/spool/postfix/{}", spam::MILTER)])
        .args([domain])
        .args([login, from])
        .args(selector)
        .clear_environment()
        .input(Zeroizing::new(include_bytes!("dkim_probe.py").to_vec()));
    crate::config_txn::run_before_deadline(runner, &command, "verify live DKIM signing", deadline)
        .await?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Removal {
    pub domain: String,
    selection: Option<Selection>,
    extra_generation: Option<NonZeroU64>,
    pub keys: Vec<PathBuf>,
    pub remove_config: bool,
    pub scanner: bool,
}

impl Removal {
    pub(crate) fn changes_config(&self) -> bool {
        self.selection.is_some()
    }

    pub(crate) fn contains(&self, path: &Path) -> bool {
        self.changes_config() && path == Path::new(CONFIG)
            || self.keys.iter().any(|key| key == path)
    }

    pub(crate) fn valid(&self) -> bool {
        validate::normalize_domain(&self.domain).ok().as_ref() == Some(&self.domain)
            && self.selection.as_ref().is_none_or(|selection| {
                valid_dkim_selector(&selection.selector)
                    && self.keys.contains(&PathBuf::from(key_path(selection)))
            })
            && self.keys.iter().all(|path| {
                is_key_path(path)
                    && self
                        .extra_generation
                        .into_iter()
                        .chain(
                            self.selection
                                .as_ref()
                                .map(|selection| selection.generation),
                        )
                        .any(|generation| {
                            path.parent() == Some(Path::new(&format!("{KEYS}/{generation}")))
                        })
            })
            && (self.changes_config()
                || !self.keys.is_empty() && !self.remove_config && !self.scanner)
    }

    pub(crate) async fn reload_and_verify(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        restoring: bool,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        if self.scanner {
            let restart = Command::new(SYSTEMCTL, SERVICE_TIMEOUT)
                .args(["restart", "--", spam::RSPAMD])
                .clear_environment();
            crate::config_txn::run_before_deadline(
                runner,
                &restart,
                "restart DKIM signer",
                deadline,
            )
            .await?;
            verify_signing(
                fs,
                runner,
                &self.domain,
                self.selection
                    .as_ref()
                    .filter(|_| restoring)
                    .map(|selection| selection.selector.as_str()),
                deadline,
            )
            .await?;
        }
        Ok(())
    }
}

pub(super) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    domain: &str,
    generation: Option<NonZeroU64>,
) -> Result<Option<Removal>, ResponseError> {
    let mut selections = read_config(fs, true)?;
    let selection = selections.remove(domain);
    let mut keys = BTreeSet::new();
    if let Some(selection) = &selection {
        keys.insert(PathBuf::from(key_path(selection)));
    }
    for generation in generation
        .into_iter()
        .chain(selection.as_ref().map(|key| key.generation))
    {
        if selections.values().any(|key| key.generation == generation) {
            return Err(conflict("duplicate DKIM ownership generation"));
        }
        let directory = PathBuf::from(format!("{KEYS}/{generation}"));
        match fs.protected_names(&directory) {
            Ok(names) => keys.extend(
                names
                    .into_iter()
                    .map(|name| directory.join(name))
                    .filter(|path| is_key_path(path)),
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(file_error(error)),
        }
    }
    if selection.is_none() && keys.is_empty() {
        return Ok(None);
    }
    let removal = Removal {
        domain: domain.to_owned(),
        remove_config: selection.is_some() && selections.is_empty(),
        scanner: selection.is_some() && spam::read_policy(fs)?.policy.enabled,
        selection,
        extra_generation: generation,
        keys: keys.into_iter().collect(),
    };
    if removal.remove_config {
        txn.stage_removal(CONFIG).map_err(file_error)?;
    } else if removal.changes_config() {
        txn.stage(
            CONFIG,
            format!("{MARKER}{}", render(&selections)?),
            0o644,
            root_owner(),
        )
        .map_err(file_error)?;
    }
    for key in &removal.keys {
        txn.stage_removal(key).map_err(file_error)?;
    }
    Ok(Some(removal))
}

async fn openssl(
    ops: &Operations,
    args: &[&str],
    input: Option<Zeroizing<Vec<u8>>>,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, ResponseError> {
    let mut command = Command::new("/usr/bin/openssl", SERVICE_TIMEOUT)
        .args(args.iter().copied())
        .stdout_limit(MAX_KEY_BYTES as usize)
        .clear_environment();
    if let Some(input) = input {
        command = command.input(input);
    }
    let output = crate::config_txn::run_before_deadline(
        ops.runner.as_ref(),
        &command,
        "DKIM key operation",
        deadline,
    )
    .await
    .map_err(|_| internal("DKIM key operation failed"))?;
    Ok(Zeroizing::new(output.stdout))
}

async fn public_key(
    ops: &Operations,
    private: &[u8],
    deadline: Instant,
) -> Result<String, ResponseError> {
    let der = openssl(
        ops,
        &["pkey", "-pubout", "-outform", "DER"],
        Some(Zeroizing::new(private.to_vec())),
        deadline,
    )
    .await?;
    if !(250..=512).contains(&der.len()) {
        return Err(internal("invalid DKIM public key"));
    }
    Ok(data_encoding::BASE64.encode(&der))
}

pub(super) async fn release(
    ops: &Operations,
    guard: &ConfigGuard,
    domain: &str,
    generation: Option<NonZeroU64>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut txn = ConfigTxn::new(ops.fs.clone());
    if let Some(removal) = stage_removal(&ops.fs, &mut txn, domain, generation)? {
        Box::pin(spam::apply_dkim(
            ops,
            guard,
            txn,
            removal.changes_config().then_some((domain, None)),
            deadline,
        ))
        .await?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn seed_signing_selection(fs: &FsRoot, domain: &str, generation: NonZeroU64) -> String {
    let selection = Selection {
        generation,
        selector: "lp0123456789abcdef0123".into(),
    };
    let path = key_path(&selection);
    let mut selections = read_config(fs, false).unwrap();
    selections.insert(domain.into(), selection);
    let config = render(&selections).unwrap();
    for path in [path.as_str(), CONFIG] {
        let local = fs.system_path("/").join(path.trim_start_matches('/'));
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
    }
    fs.write_atomic(
        CONFIG,
        format!("{MARKER}{config}").as_bytes(),
        0o644,
        root_owner(),
    )
    .unwrap();
    fs.write_atomic(&path, b"test signing key", 0o640, root_owner())
        .unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_signing_probe_requires_the_expected_milter_signature() {
        let output = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-B"])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mail/fixtures/test_dkim_probe.py"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn rspamd_signs_for_the_exact_visible_from_domain_on_validated_submission() {
        let domain = "mail.customer.example";
        let selection = Selection {
            generation: NonZeroU64::new(21).unwrap(),
            selector: "lp0123456789abcdef0123".into(),
        };
        let config = render(&BTreeMap::from([(domain.into(), selection)])).unwrap();
        assert!(config.contains("sign_authenticated = true;"));
        assert!(config.contains("sign_local = false;"));
        assert!(config.contains("sign_inbound = false;"));
        assert!(config.contains("use_esld = false;"));
        assert!(config.contains("allow_username_mismatch = true;"));
        assert!(config.contains("allow_hdrfrom_mismatch = true;"));
        assert!(config.contains("use_domain = \"header\";"));
        assert!(config.contains("try_fallback = false;"));
        assert!(config.contains(r#""mail.customer.example" { selector = "lp0123456789abcdef0123"; path = "/etc/rspamd/lpanel-dkim/21/lp0123456789abcdef0123.pem"; }"#));
    }
}
