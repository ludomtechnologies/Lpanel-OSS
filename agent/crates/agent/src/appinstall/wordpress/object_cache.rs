use std::{fs::File, io, os::unix::fs::MetadataExt, path::Path};

use data_encoding::{BASE64, HEXLOWER};
use lpanel_proto::{ResponseError, validate::WordPressAction};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};

use super::{fs_error, update_conflict};
use crate::{
    fs_root::{
        FsRoot, Owner,
        appinstall::{
            open_directory, open_update_entry, publish_wordpress_file, read_app_metadata,
            remove_wordpress_cache_file,
        },
    },
    hosted_runtime,
};

const FILE: &str = "object-cache.php";
const HEADER: &str = "<?php\n// LUDOM PANEL Redis object cache\n";
const CONFIG: &str = "$lpanel_cache_config = '";
const BODY: &str = include_str!("object_cache.php");
// Allow removal of earlier R16.2 drop-ins so they can be replaced safely.
const LEGACY_BODIES: &[&str] = &[
    "7379fcd1a114b7b139bac0db8fd9f095a4c5f647d8ba3091bc4ce7fb7e0f2701",
    "1fde08d137690723fd5a37d8ec78afb28403ad116c1fcf35f75644dbbde625c5",
    "9985b834defbe3bd5168116602b00cc453e90411e6f85c29a24a304ffa2b4288",
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    socket: String,
    password: String,
    prefix: String,
    device: u64,
    inode: u64,
}

enum DropIn {
    Missing,
    Foreign,
    Legacy(String),
    Managed(String, Settings),
}

struct Installation<'a> {
    root: &'a File,
    content: File,
    owner: Owner,
}

impl<'a> Installation<'a> {
    fn open(root: &'a File, owner: Owner) -> io::Result<Self> {
        let content = open_directory(root, Path::new("wp-content"))?;
        if content.metadata()?.uid() != owner.uid || content.metadata()?.gid() != owner.gid {
            return Err(io::Error::other(
                "Unexpected WordPress content directory owner.",
            ));
        }
        Ok(Self {
            root,
            content,
            owner,
        })
    }

    fn drop_in(&self) -> DropIn {
        let existing = match open_update_entry(&self.content, FILE.as_ref()) {
            Ok(None) => return DropIn::Missing,
            Ok(Some(_)) => read_app_metadata(&self.content, Path::new(FILE), self.owner, 32 * 1024),
            Err(error) => Err(error),
        };
        let Ok(contents) = existing else {
            return DropIn::Foreign;
        };
        let settings = contents.strip_prefix(HEADER).and_then(|text| {
            let (line, body) = text.split_once('\n')?;
            let encoded = line.strip_prefix(CONFIG)?.strip_suffix("';")?;
            let settings: Settings =
                serde_json::from_slice(&BASE64.decode(encoded.as_bytes()).ok()?).ok()?;
            let namespace = settings
                .prefix
                .strip_prefix("lpanel-wp:")?
                .strip_suffix(':')?;
            if namespace.len() != 32
                || !namespace
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return None;
            }
            Some((settings, body))
        });
        match settings {
            Some((settings, BODY)) => DropIn::Managed(contents, settings),
            Some((_, body))
                if LEGACY_BODIES.contains(
                    &HEXLOWER
                        .encode(digest(&SHA256, body.as_bytes()).as_ref())
                        .as_str(),
                ) =>
            {
                DropIn::Legacy(contents)
            }
            _ => DropIn::Foreign,
        }
    }

    fn current(&self, settings: &Settings, connection: Option<&(String, String)>) -> bool {
        self.root
            .metadata()
            .is_ok_and(|root| root.dev() == settings.device && root.ino() == settings.inode)
            && connection.is_some_and(|(socket, password)| {
                settings.socket == *socket && settings.password == *password
            })
    }

    async fn install(
        &self,
        fs: &FsRoot,
        socket: String,
        password: String,
        verify: impl AsyncFnOnce(&str, Option<&str>) -> Result<(), ResponseError>,
    ) -> Result<(), ResponseError> {
        let root = self.root.metadata().map_err(fs_error)?;
        let mut namespace = [0; 16];
        SystemRandom::new().fill(&mut namespace).map_err(|_| {
            fs_error(io::Error::other(
                "Could not create a WordPress cache namespace.",
            ))
        })?;
        let settings = Settings {
            socket,
            password,
            prefix: format!("lpanel-wp:{}:", HEXLOWER.encode(&namespace)),
            device: root.dev(),
            inode: root.ino(),
        };
        let config =
            zeroize::Zeroizing::new(serde_json::to_vec(&settings).map_err(|e| fs_error(e.into()))?);
        let contents = zeroize::Zeroizing::new(format!(
            "{HEADER}{CONFIG}{}';\n{BODY}",
            BASE64.encode(&config)
        ));
        if !matches!(self.drop_in(), DropIn::Missing) {
            return Err(update_conflict(
                "The WordPress object-cache drop-in is occupied.",
            ));
        }
        // Only the WP-CLI process receives the candidate. Normal web requests
        // can load it only after the probe succeeds and publication commits.
        verify(&settings.prefix, Some(&contents)).await?;
        let current = open_directory(self.root, Path::new("wp-content")).map_err(fs_error)?;
        if crate::fs_root::appinstall::Identity::of(&current.metadata().map_err(fs_error)?)
            != crate::fs_root::appinstall::Identity::of(&self.content.metadata().map_err(fs_error)?)
        {
            return Err(update_conflict("The WordPress content directory changed."));
        }
        publish_wordpress_file(fs, &self.content, self.owner, FILE, &contents, 0o600)
            .map_err(fs_error)
    }
}

pub(super) fn status(
    fs: &FsRoot,
    user: &str,
    root: &File,
    owner: Owner,
) -> (&'static str, Option<String>) {
    let Ok(install) = Installation::open(root, owner) else {
        return ("unavailable", None);
    };
    let connection = hosted_runtime::wordpress_cache(fs, user).ok().flatten();
    match install.drop_in() {
        DropIn::Managed(_, settings) if install.current(&settings, connection.as_ref()) => {
            ("needs_reconnect", Some(settings.prefix))
        }
        DropIn::Managed(..) | DropIn::Legacy(_) => ("needs_reconnect", None),
        DropIn::Foreign => ("occupied", None),
        DropIn::Missing if connection.is_some() => ("disabled", None),
        DropIn::Missing => ("unavailable", None),
    }
}

pub(super) async fn enable(
    fs: &FsRoot,
    user: &str,
    root: &File,
    owner: Owner,
    verify: impl AsyncFnOnce(&str, Option<&str>) -> Result<(), ResponseError>,
) -> Result<(), ResponseError> {
    let install = Installation::open(root, owner).map_err(fs_error)?;
    match install.drop_in() {
        DropIn::Foreign => Err(update_conflict(
            "An existing WordPress object-cache drop-in is managed outside the panel.",
        )),
        DropIn::Missing => {
            let (socket, password) =
                hosted_runtime::wordpress_cache(fs, user)?.ok_or_else(|| {
                    update_conflict("Enable the hosting account's Redis instance first.")
                })?;
            install.install(fs, socket, password, verify).await
        }
        DropIn::Managed(_, settings)
            if install.current(
                &settings,
                hosted_runtime::wordpress_cache(fs, user)?.as_ref(),
            ) =>
        {
            verify(&settings.prefix, None).await
        }
        _ => Err(update_conflict(
            "Disable the existing WordPress cache before reconnecting it.",
        )),
    }
}

pub(super) fn configure(
    fs: &FsRoot,
    user: &str,
    root: &File,
    owner: Owner,
    action: &WordPressAction,
) -> Result<(), ResponseError> {
    let install = Installation::open(root, owner).map_err(fs_error)?;
    let existing = install.drop_in();
    match (action, existing) {
        (_, DropIn::Foreign) => Err(update_conflict(
            "An existing WordPress object-cache drop-in is managed outside the panel.",
        )),
        (
            WordPressAction::ObjectCacheDisable {},
            DropIn::Managed(contents, _) | DropIn::Legacy(contents),
        ) => remove_wordpress_cache_file(fs, &install.content, owner, FILE, &contents)
            .map_err(fs_error),
        (WordPressAction::ObjectCacheDisable {}, DropIn::Missing) => Ok(()),
        (WordPressAction::ObjectCacheFlush {}, DropIn::Managed(_, settings))
            if install.current(
                &settings,
                hosted_runtime::wordpress_cache(fs, user)?.as_ref(),
            ) =>
        {
            Ok(())
        }
        _ => Err(update_conflict("Enable the WordPress object cache first.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::agent_owner;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[tokio::test]
    async fn only_the_managed_drop_in_can_be_removed_and_each_installation_has_a_namespace() {
        let temp = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        fs::create_dir(temp.path().join("home")).unwrap();
        let path = temp.path().join("first");
        let second_path = temp.path().join("second");
        for root in [&path, &second_path] {
            fs::create_dir_all(root.join("wp-content")).unwrap();
        }
        let owner = agent_owner();
        let root = File::open(&path).unwrap();
        let other_root = File::open(&second_path).unwrap();
        let first = Installation::open(&root, owner).unwrap();
        let second = Installation::open(&other_root, owner).unwrap();
        let socket = "/run/lpanel-cache-alice/redis.sock".to_string();
        let cache = (socket.clone(), "private-password".to_string());

        let dest = path.join("wp-content").join(FILE);
        let custom = second_path.join("custom.php");
        fs::write(&custom, "<?php // another cache").unwrap();
        symlink(&custom, &dest).unwrap();
        assert!(matches!(first.drop_in(), DropIn::Foreign));
        assert!(
            configure(
                &fs,
                "alice",
                &root,
                owner,
                &WordPressAction::ObjectCacheDisable {}
            )
            .is_err()
        );
        assert!(
            first
                .install(&fs, socket.clone(), cache.1.clone(), async |_, _| Ok(()))
                .await
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(custom).unwrap(),
            "<?php // another cache"
        );
        fs::remove_file(&dest).unwrap();

        for install in [&first, &second] {
            install
                .install(&fs, socket.clone(), cache.1.clone(), async |_, _| Ok(()))
                .await
                .unwrap();
        }
        let DropIn::Managed(contents, settings) = first.drop_in() else {
            panic!("missing drop-in")
        };
        let DropIn::Managed(_, other) = second.drop_in() else {
            panic!("missing second drop-in")
        };
        assert!(first.current(&settings, Some(&cache)));
        assert!(!second.current(&settings, Some(&cache)));
        assert_ne!(settings.prefix, other.prefix);
        assert_ne!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!contents.contains(&cache.1));
        assert!(contents.contains("$this->invalidateEpoch();"));
        assert!(!contents.to_ascii_lowercase().contains("flushdb"));
        configure(
            &fs,
            "alice",
            &root,
            owner,
            &WordPressAction::ObjectCacheDisable {},
        )
        .unwrap();
        assert!(matches!(first.drop_in(), DropIn::Missing));
        assert!(matches!(second.drop_in(), DropIn::Managed(..)));
    }

    #[tokio::test]
    async fn aborting_during_the_probe_leaves_no_live_drop_in() {
        let temp = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        let content = temp.path().join("wp-content");
        fs::create_dir(&content).unwrap();
        let root = File::open(temp.path()).unwrap();
        let install = Installation::open(&root, agent_owner()).unwrap();
        tokio::select! {
            biased;
            result = install.install(&fs, "fixture.sock".into(), "secret".into(), async |_, candidate| {
                assert!(candidate.unwrap().contains("function lpanel_is_live"));
                assert!(!content.join(FILE).exists());
                std::future::pending().await
            }) => panic!("probe unexpectedly completed: {result:?}"),
            () = std::future::ready(()) => (),
        }
        assert!(matches!(install.drop_in(), DropIn::Missing));
    }

    #[test]
    fn wordpress_authentication_and_authorization_groups_bypass_the_persistent_key_path() {
        let groups = BODY
            .split_once("private $localGroups = [")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        for group in [
            "users",
            "userlogins",
            "useremail",
            "userslugs",
            "user_meta",
            "usermeta",
            "user-queries",
            "options",
            "site-options",
            "posts",
            "post_meta",
            "post-queries",
            "global-posts",
            "term-queries",
            "comment-queries",
        ] {
            assert!(groups.contains(&format!("'{group}' => true")));
        }
        let key = BODY.split_once("private function redisKey(").unwrap().1;
        let bypass = key.find("if (isset($this->localGroups[$group])").unwrap();
        let persist = key.find("return $this->namespace").unwrap();
        assert!(key[bypass..persist].contains("return null;"));
        for operation in ["store", "get", "delete", "incr"] {
            let handler = BODY
                .split_once(&format!("function {operation}("))
                .unwrap()
                .1;
            assert!(
                handler
                    .split("function ")
                    .next()
                    .unwrap()
                    .contains("$this->redisKey($key, $group)")
            );
        }
    }
}
