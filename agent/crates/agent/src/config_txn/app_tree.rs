//! Move staged application entries with identity checks and idempotent rollback.
use std::{ffi::OsStr, fs::File, io, path::Path};

use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
use serde::{Deserialize, Serialize};

use super::ConfigTxn;
use crate::fs_root::appinstall::{Identity, move_update_entry, open_directory, open_update_entry};

const LARAVEL_CACHE: &str = "bootstrap/cache";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppTree {
    parent: Identity,
    entries: Vec<Exchange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bootstrap: Option<Bootstrap>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    staged: Identity,
    live: Identity,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    name: String,
    before: Option<Identity>,
    after: Identity,
}

impl ConfigTxn {
    pub(crate) fn prepare_app_tree(
        staged: &File,
        live: &File,
        names: Vec<String>,
        require_existing_dir: bool,
    ) -> io::Result<AppTree> {
        let mut tree = AppTree {
            parent: Identity::of(&live.metadata()?),
            entries: Vec::new(),
            bootstrap: None,
        };
        for name in names {
            if !valid_name(&name) {
                return Err(changed());
            }
            tree.entries
                .push(Exchange::prepare(staged, live, name, require_existing_dir)?);
        }
        tree.validate()?;
        Ok(tree)
    }

    pub(crate) fn prepare_wordpress_config(staged: &File, live: &File) -> io::Result<AppTree> {
        Self::prepare_site_copy_config(staged, live, "wp-config.php")
    }

    pub(crate) fn prepare_site_copy_config(
        staged: &File,
        live: &File,
        name: &str,
    ) -> io::Result<AppTree> {
        for directory in [staged, live] {
            let file = open_update_entry(directory, name.as_ref())?.ok_or_else(changed)?;
            if !file.metadata()?.is_file() {
                return Err(changed());
            }
        }
        let tree = AppTree {
            parent: Identity::of(&live.metadata()?),
            entries: vec![Exchange::prepare(staged, live, name.into(), false)?],
            bootstrap: None,
        };
        if !tree.is_site_copy_config() {
            return Err(changed());
        }
        Ok(tree)
    }

    pub(crate) fn prepare_laravel_app_tree(staged: &File, live: &File) -> io::Result<AppTree> {
        let mut tree = Self::prepare_app_tree(
            staged,
            live,
            vec!["vendor".into(), "composer.lock".into()],
            false,
        )?;
        let staged = open_directory(staged, Path::new("bootstrap"))?;
        let live = open_directory(live, Path::new("bootstrap"))?;
        let mut cache = Exchange::prepare(&staged, &live, "cache".into(), true)?;
        cache.name = LARAVEL_CACHE.into();
        tree.entries.push(cache);
        tree.bootstrap = Some(Bootstrap {
            staged: Identity::of(&staged.metadata()?),
            live: Identity::of(&live.metadata()?),
        });
        if !tree.is_laravel_dependencies() {
            return Err(changed());
        }
        Ok(tree)
    }
}

impl Exchange {
    fn prepare(
        staged: &File,
        live: &File,
        name: String,
        require_existing_dir: bool,
    ) -> io::Result<Self> {
        let next = open_update_entry(staged, OsStr::new(&name))?.ok_or_else(changed)?;
        let before = open_update_entry(live, OsStr::new(&name))?;
        if require_existing_dir
            && (!next.metadata()?.is_dir()
                || !before.as_ref().ok_or_else(changed)?.metadata()?.is_dir())
        {
            return Err(changed());
        }
        if let Some(previous) = &before
            && previous.metadata()?.is_dir() != next.metadata()?.is_dir()
        {
            return Err(changed());
        }
        Ok(Self {
            name,
            before: before
                .map(|file| file.metadata().map(|meta| Identity::of(&meta)))
                .transpose()?,
            after: Identity::of(&next.metadata()?),
        })
    }
}

impl AppTree {
    pub(crate) fn adds_only(&self) -> bool {
        self.entries.iter().all(|entry| entry.before.is_none())
    }

    pub(crate) fn is_laravel_dependencies(&self) -> bool {
        let names = self.entries.iter().map(|entry| entry.name.as_str());
        self.entries.iter().all(|entry| entry.before.is_some())
            && if self.bootstrap.is_some() {
                names.eq(["vendor", "composer.lock", LARAVEL_CACHE])
            } else {
                names.eq(["vendor", "composer.lock"])
            }
    }

    pub(crate) fn is_laravel_manifests(&self) -> bool {
        self.bootstrap.is_none()
            && self
                .entries
                .iter()
                .map(|entry| entry.name.as_str())
                .eq(["packages.php", "services.php"])
    }

    pub(crate) fn is_wordpress_config(&self) -> bool {
        self.bootstrap.is_none()
            && matches!(
                self.entries.as_slice(), [entry] if entry.name == "wp-config.php" && entry.before.is_some()
            )
    }

    pub(crate) fn is_site_copy_config(&self) -> bool {
        self.bootstrap.is_none()
            && matches!(self.entries.as_slice(), [entry] if
                entry.before.is_some() && matches!(entry.name.as_str(), "wp-config.php" | ".env" | "configuration.php"))
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.is_wordpress_config() {
            return Ok(());
        }
        let mut names = std::collections::HashSet::new();
        if self.entries.is_empty()
            || self.entries.len() > 256
            || !self
                .entries
                .iter()
                .all(|entry| valid_name(&entry.name) && names.insert(&entry.name))
            || self.bootstrap.is_some()
        {
            return Err(io::Error::other("invalid application file transaction"));
        }
        Ok(())
    }

    pub(crate) fn publish(&self, staged: &File, live: &File) -> io::Result<()> {
        self.check_parent(live)?;
        for entry in &self.entries {
            self.with_entry(staged, live, entry, |staged, live, name| {
                let current = identity(live, name)?;
                let saved = identity(staged, name)?;
                if current != entry.before || saved != Some(entry.after) {
                    return Err(changed());
                }
                move_update_entry(staged, live, name, entry.before.is_some())
            })?;
        }
        self.verify(staged, live)
    }

    pub(crate) fn verify(&self, staged: &File, live: &File) -> io::Result<()> {
        self.check_parent(live)?;
        for entry in &self.entries {
            self.with_entry(staged, live, entry, |staged, live, name| {
                if identity(live, name)? != Some(entry.after)
                    || identity(staged, name)? != entry.before
                {
                    return Err(changed());
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(crate) fn rollback(&self, staged: &File, live: &File) -> io::Result<()> {
        self.check_parent(live)?;
        let mut result = Ok(());
        for entry in self.entries.iter().rev() {
            let restore = self.with_entry(staged, live, entry, |staged, live, name| {
                let current = identity(live, name)?;
                let saved = identity(staged, name)?;
                if saved == Some(entry.after) && current == entry.before {
                    // An earlier restore may have stopped after rename.
                    live.sync_all()?;
                    return staged.sync_all();
                }
                if current != Some(entry.after) || saved != entry.before {
                    return Err(changed());
                }
                move_update_entry(live, staged, name, saved.is_some())?;
                if identity(live, name)? != entry.before
                    || identity(staged, name)? != Some(entry.after)
                {
                    return Err(changed());
                }
                Ok(())
            });
            if let Err(error) = restore {
                // Restore every unaffected entry even when a tenant moved a
                // different destination or replaced its staged counterpart.
                result = Err(error);
            }
        }
        live.sync_all()?;
        staged.sync_all()?;
        result
    }

    pub(crate) fn rollback_copy_config(&self, staged: &File, live: &File) -> io::Result<()> {
        if !self.is_site_copy_config() {
            return Err(changed());
        }
        self.check_parent(live)?;
        let entry = &self.entries[0];
        let saved = copy_config_identity(staged, &entry.name)?;
        let current = copy_config_identity(live, &entry.name)?;
        if saved == Some(entry.after) && current == Some(entry.after) {
            return Err(changed());
        }
        if saved != Some(entry.after) {
            if current != entry.before {
                // The protected stage contains the entry actually displaced
                // by the exchange, even if the tenant edited either name.
                let restore = saved.ok_or_else(changed)?;
                move_update_entry(staged, live, entry.name.as_ref(), current.is_some())?;
                if copy_config_identity(live, &entry.name)? != Some(restore) {
                    return Err(changed());
                }
            }
            if copy_config_identity(staged, &entry.name)?.is_some_and(|value| value != entry.after)
            {
                // Restore the site's config and retain any intervening tenant
                // edit under a private name in that same directory.
                let nonce = crate::database::new_operation_lock()
                    .map_err(|error| io::Error::other(error.message))?;
                rustix::fs::renameat_with(
                    staged,
                    entry.name.as_str(),
                    live,
                    format!(".lpanel-copy-rollback-{nonce}"),
                    rustix::fs::RenameFlags::NOREPLACE,
                )?;
            }
        }
        live.sync_all()?;
        staged.sync_all()
    }

    fn with_entry(
        &self,
        staged: &File,
        live: &File,
        entry: &Exchange,
        action: impl FnOnce(&File, &File, &OsStr) -> io::Result<()>,
    ) -> io::Result<()> {
        if entry.name != LARAVEL_CACHE {
            return action(staged, live, OsStr::new(&entry.name));
        }
        let bootstrap = self.bootstrap.as_ref().ok_or_else(changed)?;
        let staged = open_directory(staged, Path::new("bootstrap"))?;
        let live = open_directory(live, Path::new("bootstrap"))?;
        if Identity::of(&staged.metadata()?) != bootstrap.staged
            || Identity::of(&live.metadata()?) != bootstrap.live
        {
            return Err(changed());
        }
        action(&staged, &live, OsStr::new("cache"))
    }

    fn check_parent(&self, live: &File) -> io::Result<()> {
        if Identity::of(&live.metadata()?) != self.parent {
            return Err(changed());
        }
        Ok(())
    }
}

fn copy_config_identity(dir: &File, name: &str) -> io::Result<Option<Identity>> {
    match openat2(
        dir,
        name,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_XDEV),
    ) {
        Ok(fd) => File::from(fd)
            .metadata()
            .map(|info| Some(Identity::of(&info))),
        Err(nix::errno::Errno::ENOENT | nix::errno::Errno::EXDEV) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn identity(dir: &File, name: &OsStr) -> io::Result<Option<Identity>> {
    open_update_entry(dir, name)?
        .map(|file| file.metadata().map(|meta| Identity::of(&meta)))
        .transpose()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        && !matches!(name, "." | ".." | "wp-content" | "wp-config.php")
}

fn changed() -> io::Error {
    io::Error::other("application update destination changed")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn database_copy_rollback_preserves_tenant_edits_and_can_be_replayed() {
        for published in [false, true] {
            let staged = tempfile::tempdir().unwrap();
            let live = tempfile::tempdir().unwrap();
            let live_config = live.path().join(".env");
            fs::write(&live_config, b"old").unwrap();
            fs::write(staged.path().join(".env"), b"new").unwrap();
            let stage = File::open(staged.path()).unwrap();
            let destination = File::open(live.path()).unwrap();
            let tree = ConfigTxn::prepare_site_copy_config(&stage, &destination, ".env").unwrap();
            if published {
                tree.publish(&stage, &destination).unwrap();
            }
            fs::write(live.path().join("replacement"), b"tenant config").unwrap();
            fs::rename(live.path().join("replacement"), &live_config).unwrap();
            if !published {
                tree.publish(&stage, &destination).unwrap_err();
            }
            for _ in 0..2 {
                tree.rollback_copy_config(&stage, &destination).unwrap();
                assert_eq!(
                    fs::read(&live_config).unwrap(),
                    if published {
                        b"old".as_slice()
                    } else {
                        b"tenant config".as_slice()
                    }
                );
            }
            if published {
                let saved = fs::read_dir(live.path())
                    .unwrap()
                    .find_map(|entry| {
                        let entry = entry.unwrap();
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".lpanel-copy-rollback-")
                            .then(|| fs::read(entry.path()).unwrap())
                    })
                    .unwrap();
                assert_eq!(saved, b"tenant config");
            }
        }
    }

    #[test]
    fn plugin_exchange_retains_working_directory_for_rollback() {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        let live = root.path().join("live");
        fs::create_dir_all(staged.join("plugin")).unwrap();
        fs::create_dir_all(live.join("plugin")).unwrap();
        fs::write(staged.join("plugin/main.php"), b"new").unwrap();
        fs::write(live.join("plugin/main.php"), b"old").unwrap();
        let stage_dir = File::open(&staged).unwrap();
        let live_dir = File::open(&live).unwrap();
        let tree = ConfigTxn::prepare_app_tree(&stage_dir, &live_dir, vec!["plugin".into()], true)
            .unwrap();
        tree.publish(&stage_dir, &live_dir).unwrap();
        assert_eq!(fs::read(live.join("plugin/main.php")).unwrap(), b"new");
        assert_eq!(fs::read(staged.join("plugin/main.php")).unwrap(), b"old");
        tree.rollback(&stage_dir, &live_dir).unwrap();
        tree.rollback(&stage_dir, &live_dir).unwrap();
        assert_eq!(fs::read(live.join("plugin/main.php")).unwrap(), b"old");
    }

    #[test]
    fn core_rollback_restores_entries_after_partial_publication() {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        let live = root.path().join("live");
        fs::create_dir(&staged).unwrap();
        fs::create_dir(&live).unwrap();
        for name in ["index.php", "wp-login.php", "readme.html"] {
            fs::write(staged.join(name), b"new").unwrap();
        }
        fs::write(live.join("index.php"), b"old").unwrap();
        let stage_dir = File::open(&staged).unwrap();
        let live_dir = File::open(&live).unwrap();
        let tree = ConfigTxn::prepare_app_tree(
            &stage_dir,
            &live_dir,
            vec![
                "index.php".into(),
                "wp-login.php".into(),
                "readme.html".into(),
            ],
            false,
        )
        .unwrap();
        fs::write(live.join("readme.html"), b"tenant edit").unwrap();
        tree.publish(&stage_dir, &live_dir).unwrap_err();
        tree.rollback(&stage_dir, &live_dir).unwrap_err();
        assert_eq!(fs::read(live.join("index.php")).unwrap(), b"old");
        assert!(!live.join("wp-login.php").exists());
        assert_eq!(fs::read(live.join("readme.html")).unwrap(), b"tenant edit");
    }

    #[test]
    fn core_rollback_can_resume_after_an_interrupted_exchange() {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        let live = root.path().join("live");
        fs::create_dir(&staged).unwrap();
        fs::create_dir(&live).unwrap();
        for name in ["index.php", "wp-login.php"] {
            fs::write(staged.join(name), b"new").unwrap();
        }
        fs::write(live.join("index.php"), b"old").unwrap();
        let stage = File::open(&staged).unwrap();
        let destination = File::open(&live).unwrap();
        let tree = ConfigTxn::prepare_app_tree(
            &stage,
            &destination,
            vec!["index.php".into(), "wp-login.php".into()],
            false,
        )
        .unwrap();
        move_update_entry(&stage, &destination, OsStr::new("index.php"), true).unwrap();
        tree.rollback(&stage, &destination).unwrap();
        tree.rollback(&stage, &destination).unwrap();
        assert_eq!(fs::read(live.join("index.php")).unwrap(), b"old");
        assert!(!live.join("wp-login.php").exists());
        assert_eq!(fs::read(staged.join("index.php")).unwrap(), b"new");
    }
}
