//! WordPress publication uses the account launch lock and its own durable
//! journal. A database upgrade or tenant filesystem drift must never hold or
//! poison the global configuration transaction lock.
use std::{ffi::OsStr, fs::File, io};

use serde::{Deserialize, Serialize};

use super::ConfigTxn;
use crate::fs_root::appinstall::{Identity, move_update_entry, open_update_entry};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WordPressTree {
    parent: Identity,
    entries: Vec<Exchange>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    name: String,
    before: Option<Identity>,
    after: Identity,
}

impl ConfigTxn {
    pub(crate) fn prepare_wordpress_tree(
        staged: &File,
        live: &File,
        names: Vec<String>,
        require_existing_dir: bool,
    ) -> io::Result<WordPressTree> {
        let mut tree = WordPressTree {
            parent: Identity::of(&live.metadata()?),
            entries: Vec::new(),
        };
        for name in names {
            if !valid_name(&name) {
                return Err(changed());
            }
            let name_os = OsStr::new(&name);
            let next = open_update_entry(staged, name_os)?.ok_or_else(changed)?;
            let before = open_update_entry(live, name_os)?;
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
            tree.entries.push(Exchange {
                name,
                before: before
                    .map(|file| file.metadata().map(|meta| Identity::of(&meta)))
                    .transpose()?,
                after: Identity::of(&next.metadata()?),
            });
        }
        tree.validate()?;
        Ok(tree)
    }
}

impl WordPressTree {
    pub(crate) fn validate(&self) -> io::Result<()> {
        let mut names = std::collections::HashSet::new();
        if self.entries.is_empty()
            || self.entries.len() > 256
            || !self
                .entries
                .iter()
                .all(|entry| valid_name(&entry.name) && names.insert(&entry.name))
        {
            return Err(io::Error::other("invalid WordPress file transaction"));
        }
        Ok(())
    }

    pub(crate) fn publish(&self, staged: &File, live: &File) -> io::Result<()> {
        self.check_parent(live)?;
        for entry in &self.entries {
            let name = OsStr::new(&entry.name);
            if identity(live, name)? != entry.before || identity(staged, name)? != Some(entry.after)
            {
                return Err(changed());
            }
            move_update_entry(staged, live, name, entry.before.is_some())?;
        }
        self.verify(staged, live)
    }

    pub(crate) fn verify(&self, staged: &File, live: &File) -> io::Result<()> {
        self.check_parent(live)?;
        for entry in &self.entries {
            let name = OsStr::new(&entry.name);
            if identity(live, name)? != Some(entry.after) || identity(staged, name)? != entry.before
            {
                return Err(changed());
            }
        }
        Ok(())
    }

    pub(crate) fn rollback(&self, staged: &File, live: &File) -> io::Result<()> {
        self.check_parent(live)?;
        let mut result = Ok(());
        for entry in self.entries.iter().rev() {
            let name = OsStr::new(&entry.name);
            let restore = || -> io::Result<()> {
                let current = identity(live, name)?;
                let saved = identity(staged, name)?;
                if saved == Some(entry.after) && current == entry.before {
                    return Ok(()); // Never applied, or already restored.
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
            };
            if let Err(error) = restore() {
                // Restore every unaffected entry even when a tenant moved a
                // different destination or replaced its staged counterpart.
                result = Err(error);
            }
        }
        live.sync_all()?;
        staged.sync_all()?;
        result
    }

    fn check_parent(&self, live: &File) -> io::Result<()> {
        if Identity::of(&live.metadata()?) != self.parent {
            return Err(changed());
        }
        Ok(())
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
    io::Error::other("WordPress update destination changed")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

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
        let tree =
            ConfigTxn::prepare_wordpress_tree(&stage_dir, &live_dir, vec!["plugin".into()], true)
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
        let tree = ConfigTxn::prepare_wordpress_tree(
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
}
