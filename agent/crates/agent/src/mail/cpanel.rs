use std::{
    fs::File,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

use crate::backup::cpanel as backup;

use super::*;

const JOURNALS: &str = "/var/lib/lpanel-agent/cpanel-mail";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    domain: String,
    site_id: u64,
    revision: u64,
    generation: Option<NonZeroU64>,
    project: u32,
    previous_quota: Option<storage::Capacity>,
    ids: Vec<String>,
}

pub(super) struct Import {
    pub(super) stage: Option<Stage>,
}

pub(super) struct Stage {
    pub(super) project: u32,
    destination: Destination,
    storage: storage::ImportProject,
    workspace: File,
    ids: Vec<String>,
}

impl Stage {
    pub(super) fn destination_matches(
        &self,
        current: Option<&PublishedDomain>,
        generation: Option<NonZeroU64>,
    ) -> bool {
        self.destination == Destination::new(current, generation)
    }

    pub(super) async fn publish(self, deadline: Instant) -> Result<(), ResponseError> {
        tokio::task::spawn_blocking(move || {
            self.storage.handoff(&self.workspace, &self.ids, deadline)
        })
        .await
        .map_err(|_| internal("cPanel Maildir handoff worker failed"))?
        .map_err(file_error)
    }
}

#[derive(PartialEq, Eq)]
struct Destination {
    revision: Option<(u64, u64)>,
    generation: Option<NonZeroU64>,
}

impl Destination {
    fn new(current: Option<&PublishedDomain>, generation: Option<NonZeroU64>) -> Self {
        Self {
            revision: current.map(|entry| (entry.settings.site_id, entry.settings.revision)),
            generation,
        }
    }
}

fn journal_path(user: &str) -> PathBuf {
    Path::new(JOURNALS).join(format!("{user}.json"))
}

pub(super) fn pending(
    fs: &FsRoot,
    user: &str,
    domain: Option<&str>,
) -> Result<bool, ResponseError> {
    Ok(Journal::load(fs, user)?
        .is_some_and(|journal| domain.is_none_or(|domain| domain == journal.domain)))
}

pub(super) fn reservation(
    fs: &FsRoot,
    user: &str,
) -> Result<Option<storage::Capacity>, ResponseError> {
    Ok(Journal::load(fs, user)?.map(|journal| journal.previous_quota.unwrap_or_default()))
}

impl Journal {
    fn load(fs: &FsRoot, user: &str) -> Result<Option<Self>, ResponseError> {
        let contents = match read_file(fs, journal_path(user), 8192) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(file_error(error)),
        };
        let journal: Self =
            serde_json::from_str(&contents).map_err(|_| internal("invalid cPanel mail journal"))?;
        if journal.project == 0
            || journal.ids.is_empty()
            || journal.ids.len() > 20
            || journal
                .ids
                .iter()
                .any(|id| !validate::hosted_runtime::valid_id(id))
        {
            return Err(internal("invalid cPanel mail journal"));
        }
        Ok(Some(journal))
    }

    fn store(&self, fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
        fs.durable_private_directory(Path::new(JOURNALS))
            .map_err(file_error)?;
        let contents = serde_json::to_vec(self)
            .map_err(|_| internal("could not encode cPanel mail journal"))?;
        fs.write_atomic(journal_path(user), &contents, 0o600, root_owner())
            .map_err(file_error)
    }

    fn committed(&self, fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
        let domains = read_state(fs)?;
        let committed = domains.get(&self.domain).is_some_and(|entry| {
            entry.settings.user == user
                && entry.settings.site_id == self.site_id
                && entry.settings.revision == self.revision
                && entry.project == Some(self.project)
                && self.ids.iter().all(|id| {
                    entry
                        .settings
                        .mailboxes
                        .iter()
                        .any(|mailbox| &mailbox.id == id)
                })
        });
        if committed && tracking::published_generation(fs, &self.domain)? == self.generation {
            return Ok(true);
        }
        if domains.values().any(|entry| {
            entry.settings.user == user
                && (entry
                    .settings
                    .mailboxes
                    .iter()
                    .any(|mailbox| self.ids.contains(&mailbox.id))
                    || entry.retired.iter().any(|id| self.ids.contains(id)))
        }) {
            return Err(conflict(
                "cPanel mail recovery overlaps published mailbox data",
            ));
        }
        Ok(false)
    }
}

async fn configuration(ops: &Operations, deadline: Instant) -> Result<ConfigGuard, ResponseError> {
    ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

// The caller owns the account lock across staging, publication and recovery.
pub(super) async fn apply(
    ops: &Operations,
    input: MailDomain,
    host: Option<&str>,
    source: validate::cpanel::Service,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let user = input.user.clone();
    let source = backup::mail_source(&ops.fs, source, input.catch_all.clone(), deadline).await?;
    let result = async {
        let stage = if input.mailboxes.is_empty() {
            None
        } else {
            stage(ops, &input, source, deadline, reserve).await?
        };
        Box::pin(publish_with_import(
            ops,
            input,
            host,
            deadline,
            false,
            storage::prepare,
            Some(Import { stage }),
        ))
        .await
    }
    .await;
    // The RPC deadline may have expired. Cleanup has its own budget, and
    // the durable record survives both cleanup failures and agent restarts.
    if let Err(error) = recover(ops, &user, Instant::now() + backup::TIMEOUT).await {
        tracing::warn!(%user, message = %error.message, "cPanel mail import recovery is pending");
        if result.is_ok() {
            return Err(error);
        }
    }
    result
}

async fn stage(
    ops: &Operations,
    input: &MailDomain,
    source: backup::MailSource,
    deadline: Instant,
    reserve: impl FnOnce(&FsRoot, &MailDomain, Instant) -> Result<Option<Reservation>, ResponseError>,
) -> Result<Option<Stage>, ResponseError> {
    let reservation = {
        let _guard = configuration(ops, deadline).await?;
        reserve(&ops.fs, input, deadline)?
    };
    let Some(Reservation {
        journal,
        destination,
        storage,
        workspace,
    }) = reservation
    else {
        return Ok(None);
    };
    let workspace = storage::sync_quota(workspace).await?;
    let digest = source.digest.clone();
    backup::stage_mail(
        ops,
        storage.owner,
        workspace.try_clone().map_err(file_error)?,
        input,
        source,
        deadline,
    )
    .await?;
    backup::apply_mail_stage(
        ops,
        storage.owner,
        workspace.try_clone().map_err(file_error)?,
        &journal.ids,
        backup::MailStageAction::Publish(&digest),
        deadline,
    )
    .await?;
    tokio::task::spawn_blocking(move || {
        storage.prepare_handoff(&workspace, &journal.ids, deadline)?;
        Ok(Some(Stage {
            project: journal.project,
            destination,
            storage,
            workspace,
            ids: journal.ids,
        }))
    })
    .await
    .map_err(|_| internal("cPanel Maildir preparation worker failed"))?
    .map_err(file_error)
}

struct Reservation {
    journal: Journal,
    destination: Destination,
    storage: storage::ImportProject,
    workspace: File,
}

fn reserve(
    fs: &FsRoot,
    input: &MailDomain,
    deadline: Instant,
) -> Result<Option<Reservation>, ResponseError> {
    let user = &input.user;
    site::require_site_owner(fs, user, &input.domain, deadline)?;
    let mut domains = read_state(fs)?;
    let mut settings = input.clone();
    let generation = settings.ownership_generation.take();
    let current = domains.get(&input.domain);
    let published_generation = tracking::published_generation(fs, &input.domain)?;
    let destination = Destination::new(current, published_generation);
    if let Some(entry) = current
        && !entry.settings.is_empty()
    {
        if same_revision(&entry.settings, &settings) && published_generation == generation {
            return Ok(None);
        }
        return Err(conflict("the destination already has mail settings"));
    }
    let (project, _) = account::mail_allocation(fs, user)?;
    let ids = input
        .mailboxes
        .iter()
        .map(|mailbox| mailbox.id.clone())
        .collect::<Vec<_>>();
    if domains.values().any(|entry| {
        entry
            .settings
            .mailboxes
            .iter()
            .any(|mailbox| ids.contains(&mailbox.id))
            || (entry.settings.user == *user && entry.retired.iter().any(|id| ids.contains(id)))
    }) {
        return Err(conflict("mailbox ID is already in use"));
    }
    let previous_quota = storage::before_import(
        fs,
        user,
        project,
        ids.iter()
            .flat_map(|id| [id.clone(), backup::mail_stage_name(id)]),
    )?;
    let journal = Journal {
        domain: input.domain.clone(),
        site_id: input.site_id,
        revision: input.revision,
        generation,
        project,
        previous_quota,
        ids,
    };
    check_deadline(deadline)?;
    journal.store(fs, user)?;
    update_account_limit(&mut domains, input);
    domains.insert(
        input.domain.clone(),
        PublishedDomain {
            settings,
            revoked: Vec::new(),
            retired: Vec::new(),
            credentials_pending: false,
            project: Some(project),
        },
    );
    storage::prepare_import(fs, &mut domains, user)?;
    let storage = storage::import_project(fs, user, project)?;
    let workspace = storage.workspace().map_err(file_error)?;
    Ok(Some(Reservation {
        journal,
        destination,
        storage,
        workspace,
    }))
}

pub(super) async fn recover(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    recover_with(
        ops,
        user,
        deadline,
        storage::rollback_directory,
        storage::rollback_quota,
    )
    .await
}

async fn recover_with(
    ops: &Operations,
    user: &str,
    deadline: Instant,
    open_directory: impl FnOnce(
        &FsRoot,
        &str,
        u32,
        Option<storage::Capacity>,
    ) -> Result<Option<storage::ImportProject>, ResponseError>,
    restore_quota: impl FnOnce(
        &FsRoot,
        &str,
        u32,
        Option<storage::Capacity>,
    ) -> Result<File, ResponseError>,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let Some(journal) = Journal::load(fs, user)? else {
        return Ok(());
    };
    let committed = {
        // Resolve the configuration journal before deciding if delivery
        // can use these Maildirs. The account lock keeps that decision valid.
        let _guard = configuration(ops, deadline).await?;
        journal.committed(fs, user)?
    };
    let storage = open_directory(fs, user, journal.project, journal.previous_quota)?;
    if committed {
        if let Some(storage) = storage {
            storage.remove_workspace().map_err(file_error)?;
        }
        return fs.remove_file(&journal_path(user)).map_err(file_error);
    }
    if let Some(storage) = storage {
        let ids = journal.ids.clone();
        let (storage, workspace) = tokio::task::spawn_blocking(move || {
            let workspace = storage.reclaim(&ids, deadline)?;
            Ok::<_, io::Error>((storage, workspace))
        })
        .await
        .map_err(|_| internal("cPanel Maildir recovery worker failed"))?
        .map_err(file_error)?;
        if let Some(workspace) = workspace {
            backup::apply_mail_stage(
                ops,
                storage.owner,
                workspace,
                &journal.ids,
                backup::MailStageAction::Cleanup,
                deadline,
            )
            .await?;
            storage.remove_workspace().map_err(file_error)?;
        }
    }
    let guard = configuration(ops, deadline).await?;
    check_deadline(deadline)?;
    let store = restore_quota(fs, user, journal.project, journal.previous_quota)?;
    drop(guard);
    storage::sync_quota(store).await?;
    fs.remove_file(&journal_path(user)).map_err(file_error)
}

pub(crate) async fn retry_pending(ops: &Operations) {
    loop {
        match ops.fs.protected_names(Path::new(JOURNALS)) {
            Ok(names) => {
                for name in &names {
                    let Some(user) = name
                        .to_str()
                        .and_then(|name| name.strip_suffix(".json"))
                        .filter(|user| validate::account_name(user).is_ok())
                    else {
                        continue;
                    };
                    if let Ok(Some(_lock)) = ops.try_lock_account_database(user)
                        && let Err(error) =
                            recover(ops, user, Instant::now() + backup::TIMEOUT).await
                    {
                        tracing::warn!(%user, message = %error.message, "cPanel mail import recovery is pending");
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => tracing::warn!(%error, "could not read pending cPanel mail imports"),
        }
        sleep(Duration::from_secs(30)).await;
    }
}

#[cfg(test)]
mod tests {
    use nix::unistd::{Gid, Uid, chown};
    use std::{
        future::Future,
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            process::ExitStatusExt,
        },
        pin::Pin,
        process::{ExitStatus, Output},
        sync::{Arc, atomic::Ordering},
    };
    use tokio::sync::Notify;

    use super::*;
    use crate::mail::tests::{fixture, settings};

    const USER: &str = "alice";
    const PROJECT: u32 = 1001;

    struct ImportRunner {
        mail: Arc<dyn CommandRunner>,
        directory: PathBuf,
        entered_copy: Notify,
        resume_copy: Option<Notify>,
    }

    impl CommandRunner for ImportRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let input = settings();
                let id = &input.mailboxes[0].id;
                let workspace = self.directory.join(storage::CPANEL_WORKSPACE);
                let stage = workspace.join(backup::mail_stage_name(id));
                let mailbox = workspace.join(id);
                let owner = fixture_owner();
                if command
                    .args
                    .first()
                    .is_some_and(|arg| arg == "backup-worker")
                {
                    assert_eq!(command.args[2], owner.uid.to_string().as_str());
                    assert_eq!(command.args[3], owner.gid.to_string().as_str());
                    let meta = std::fs::metadata(&workspace)?;
                    assert_eq!((meta.uid(), meta.gid()), (owner.uid, owner.gid));
                }
                if command.args.iter().any(|arg| arg == "copy-cpanel-mail") {
                    self.entered_copy.notify_one();
                    if let Some(resume) = &self.resume_copy {
                        resume.notified().await;
                    }
                    std::fs::create_dir(&stage)?;
                    let message = stage.join("message");
                    std::fs::write(&message, "fixture message")?;
                    for (path, mode) in [(&stage, 0o700), (&message, 0o600)] {
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
                        chown(
                            path,
                            Some(Uid::from_raw(owner.uid)),
                            Some(Gid::from_raw(owner.gid)),
                        )?;
                    }
                } else if command.args.iter().any(|arg| arg == "publish-cpanel-mail") {
                    std::fs::rename(stage, mailbox)?;
                } else if command.args.iter().any(|arg| arg == "clean-cpanel-mail") {
                    for path in [stage, mailbox] {
                        match std::fs::remove_dir_all(path) {
                            Ok(()) => (),
                            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                            Err(error) => return Err(error),
                        }
                    }
                } else {
                    return self.mail.run(command).await;
                }
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            })
        }
    }

    fn fixture_owner() -> Owner {
        if geteuid().is_root() {
            Owner {
                uid: PROJECT,
                gid: PROJECT + 1,
            }
        } else {
            root_owner()
        }
    }

    fn fixture_storage(directory: &Path) -> storage::ImportProject {
        let mail_owner = if geteuid().is_root() {
            Owner { uid: 150, gid: 155 }
        } else {
            root_owner()
        };
        storage::ImportProject {
            directory: File::open(directory).unwrap(),
            owner: fixture_owner(),
            mail_owner,
        }
    }

    fn reserve_fixture(
        fs: &FsRoot,
        input: &MailDomain,
        directory: &Path,
        previous_quota: Option<storage::Capacity>,
    ) -> Result<Option<Reservation>, ResponseError> {
        let journal = Journal {
            domain: input.domain.clone(),
            site_id: input.site_id,
            revision: input.revision,
            generation: input.ownership_generation,
            project: PROJECT,
            previous_quota,
            ids: vec![input.mailboxes[0].id.clone()],
        };
        journal.store(fs, USER)?;
        let storage = fixture_storage(directory);
        let workspace = storage.workspace().unwrap();
        Ok(Some(Reservation {
            journal,
            destination: Destination::new(None, None),
            storage,
            workspace,
        }))
    }

    fn source() -> backup::MailSource {
        backup::MailSource {
            file: tempfile::tempfile().unwrap(),
            digest: "c".repeat(64),
        }
    }

    #[tokio::test]
    async fn copy_releases_configuration_lock_and_publication_rechecks_revision() {
        let (_root, mut ops, mail) = fixture();
        let project = tempfile::tempdir().unwrap();
        let runner = Arc::new(ImportRunner {
            mail,
            directory: project.path().into(),
            entered_copy: Notify::new(),
            resume_copy: Some(Notify::new()),
        });
        ops.runner = runner.clone();
        let deadline = Instant::now() + Duration::from_secs(15);
        let ops = Arc::new(ops);
        let import_ops = ops.clone();
        let path = runner.directory.clone();
        let copy = tokio::spawn(async move {
            let _account = import_ops
                .lock_account_database(USER, deadline)
                .await
                .unwrap();
            let input = settings();
            let stage = stage(&import_ops, &input, source(), deadline, |fs, input, _| {
                reserve_fixture(fs, input, &path, None)
            })
            .await
            .unwrap();
            Box::pin(publish_with_import(
                &import_ops,
                input,
                Some("mail.panel.test"),
                deadline,
                false,
                storage::prepare,
                Some(Import { stage }),
            ))
            .await
        });

        timeout_at(deadline, runner.entered_copy.notified())
            .await
            .unwrap();
        {
            let guard = configuration(&ops, Instant::now() + Duration::from_secs(2))
                .await
                .unwrap();
            let mut newer = settings();
            newer.revision += 1;
            newer.ownership_generation = None;
            newer.mailboxes.clear();
            newer.forwarders.clear();
            newer.catch_all = None;
            write_state(
                &ops.fs,
                &BTreeMap::from([(
                    newer.domain.clone(),
                    PublishedDomain {
                        settings: newer,
                        revoked: Vec::new(),
                        retired: Vec::new(),
                        credentials_pending: false,
                        project: None,
                    },
                )]),
            )
            .unwrap();
            drop(guard);
        }
        runner.resume_copy.as_ref().unwrap().notify_one();
        let error = copy.await.unwrap().unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains("changed during import"));
        assert!(!project.path().join(&settings().mailboxes[0].id).exists());
    }

    #[tokio::test]
    async fn recovery_reclaims_maildirs_and_restores_quota_after_failed_mail_validation() {
        let prior = serde_json::from_str(r#"{"bytes":1024,"inodes":64}"#).unwrap();
        for previous in [None, Some(prior)] {
            check_failed_import_recovery(previous).await;
        }
    }

    async fn check_failed_import_recovery(prior: Option<storage::Capacity>) {
        let (_root, mut ops, mail) = fixture();
        let project = tempfile::tempdir().unwrap();
        let quota = project.path().join("quota");
        std::fs::write(&quota, "import quota").unwrap();
        mail.fail_validation.store(true, Ordering::Relaxed);
        ops.runner = Arc::new(ImportRunner {
            mail,
            directory: project.path().into(),
            entered_copy: Notify::new(),
            resume_copy: None,
        });

        let deadline = Instant::now() + Duration::from_secs(15);
        let input = settings();
        let stage = stage(&ops, &input, source(), deadline, |fs, input, _| {
            reserve_fixture(fs, input, project.path(), prior)
        })
        .await
        .unwrap();
        let mailbox = project.path().join(&input.mailboxes[0].id);
        let error = Box::pin(publish_with_import(
            &ops,
            input,
            Some("mail.panel.test"),
            deadline,
            false,
            storage::prepare,
            Some(Import { stage }),
        ))
        .await
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed));
        assert_eq!(error.message, "mail configuration could not be applied");
        assert!(mailbox.join("message").is_file());
        assert!(read_state(&ops.fs).unwrap().is_empty());

        let open = |_: &FsRoot, _: &str, project_id, previous_quota| {
            assert_eq!(project_id, PROJECT);
            assert_eq!(previous_quota, prior);
            Ok(Some(fixture_storage(project.path())))
        };
        let failed = recover_with(&ops, USER, deadline, open, |_, _, _, _| {
            assert!(!mailbox.exists());
            Err(internal("simulated quota write failure"))
        })
        .await;
        assert!(failed.is_err());
        assert!(pending(&ops.fs, USER, None).unwrap());

        recover_with(
            &ops,
            USER,
            deadline,
            open,
            |_, _, project_id, previous_quota| {
                assert!(!mailbox.exists());
                assert_eq!(project_id, PROJECT);
                assert_eq!(previous_quota, prior);
                if previous_quota.is_some() {
                    std::fs::write(&quota, "original quota").unwrap();
                } else {
                    std::fs::remove_file(&quota).unwrap();
                }
                Ok(File::open(project.path()).unwrap())
            },
        )
        .await
        .unwrap();
        if prior.is_some() {
            assert_eq!(std::fs::read_to_string(quota).unwrap(), "original quota");
        } else {
            assert!(!quota.exists());
        }
        assert!(!pending(&ops.fs, USER, None).unwrap());
    }

    #[tokio::test]
    async fn recovery_preserves_committed_maildirs_after_a_lost_reply() {
        let (_root, mut ops, mail) = fixture();
        let project = tempfile::tempdir().unwrap();
        ops.runner = Arc::new(ImportRunner {
            mail,
            directory: project.path().into(),
            entered_copy: Notify::new(),
            resume_copy: None,
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        let input = settings();
        let stage = stage(&ops, &input, source(), deadline, |fs, input, _| {
            reserve_fixture(fs, input, project.path(), None)
        })
        .await
        .unwrap();
        let mailbox = project.path().join(&input.mailboxes[0].id);
        Box::pin(publish_with_import(
            &ops,
            input,
            Some("mail.panel.test"),
            deadline,
            false,
            storage::prepare,
            Some(Import { stage }),
        ))
        .await
        .unwrap();
        assert!(pending(&ops.fs, USER, None).unwrap());
        recover_with(
            &ops,
            USER,
            deadline,
            |_, _, _, _| Ok(Some(fixture_storage(project.path()))),
            |_, _, _, _| panic!("committed quota"),
        )
        .await
        .unwrap();
        assert!(mailbox.join("message").is_file());
        let owner = fixture_storage(project.path()).mail_owner;
        let message = std::fs::metadata(mailbox.join("message")).unwrap();
        assert_eq!((message.uid(), message.gid()), (owner.uid, owner.gid));
        assert!(!project.path().join(storage::CPANEL_WORKSPACE).exists());
        assert!(!pending(&ops.fs, USER, None).unwrap());
    }
}
