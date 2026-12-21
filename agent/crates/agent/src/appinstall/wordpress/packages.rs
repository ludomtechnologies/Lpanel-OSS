use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
    time::Duration,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::{task::spawn_blocking, time::Instant};

use super::super::{
    ARCHIVE_LIMIT, Pending, ScopedCommand, VENDOR_DOWNLOAD_OWNER, check_deadline, checksum_for,
    fetch_command, fs_error,
};
use super::Update;
use crate::{
    database,
    fs_root::{
        Owner,
        appinstall::{Workspace, open_directory, prepare_update_tree},
    },
    operations::Operations,
};

const PACKAGE_CHECKS: &str = include_str!("../../../recipes/wordpress-packages.php");
const METADATA_LIMIT: u64 = 8 * 1024 * 1024;
const HEAD_LIMIT: u64 = 16 * 1024;

#[derive(Deserialize)]
struct Offers {
    offers: Vec<Offer>,
}

#[derive(Deserialize)]
struct Offer {
    response: String,
    locale: String,
    version: String,
    download: String,
}

#[derive(Deserialize)]
struct ExtensionInfo {
    slug: String,
    version: String,
    download_link: String,
}

#[derive(Deserialize)]
pub(super) struct PluginOffer {
    pub name: String,
    pub file: Option<String>,
    pub update_version: String,
    pub update_package: Option<String>,
}

impl PluginOffer {
    fn url(&self) -> Result<&str, ResponseError> {
        let url = self.update_package.as_deref().ok_or_else(unverified)?;
        if !validate::wordpress_slug(&self.name) || !package_version(&self.update_version) {
            return Err(unverified());
        }
        if let Some(file) = &self.file
            && !file.split_once('/').is_some_and(|(dir, basename)| {
                dir == self.name
                    && basename.ends_with(".php")
                    && super::super::relative_path(basename)
                    && !basename.contains('/')
            })
        {
            return Err(unverified());
        }
        let filename = format!("{}.{}.zip", self.name, self.update_version);
        if ["/plugins/", "/plugin/"].iter().any(|prefix| {
            url == format!("https://downloads.wordpress.org{prefix}{filename}")
                || url == format!("https://downloads.wordpress.org{prefix}{}.zip", self.name)
        }) {
            Ok(url)
        } else {
            Err(unverified())
        }
    }
}

pub(super) struct Vendor<'a> {
    ops: &'a Operations,
    pub workspace: Arc<Workspace>,
    unit: String,
    deadline: Instant,
    unsettled: bool,
    pub retain: bool,
}

impl<'a> Vendor<'a> {
    pub fn new(ops: &'a Operations, deadline: Instant) -> Result<Self, ResponseError> {
        let id = database::new_operation_lock()?;
        Ok(Self {
            ops,
            workspace: Arc::new(
                Workspace::create_vendor(&ops.fs, &id, VENDOR_DOWNLOAD_OWNER).map_err(fs_error)?,
            ),
            unit: Pending::unit(&id),
            deadline,
            unsettled: false,
            retain: false,
        })
    }

    pub async fn core(
        &mut self,
        update: &mut Update<'_>,
        installed: &str,
        locale: &str,
        minor_only: bool,
    ) -> Result<Option<(Vec<String>, String)>, ResponseError> {
        let current = release_version(installed).ok_or_else(unverified)?;
        let feed = format!(
            "https://api.wordpress.org/core/version-check/1.7/?version={installed}&locale={locale}"
        );
        let offers: Offers = self.metadata(&feed).await?;
        let Some(offer) = offers.offers.iter().find(|offer| {
            offer.locale == locale
                && (matches!(offer.response.as_str(), "upgrade" | "latest")
                    || minor_only && offer.response == "autoupdate")
                && (!minor_only || same_series(installed, &offer.version))
        }) else {
            if minor_only {
                return Ok(None);
            }
            // An up-to-date site can receive just the en_US latest offer.
            if offers.offers.iter().any(|offer| {
                offer.locale == "en_US"
                    && offer.response == "latest"
                    && release_version(&offer.version) == Some(current.clone())
            }) {
                return Ok(None);
            }
            return Err(unverified());
        };
        let version = release_version(&offer.version).ok_or_else(unverified)?;
        if version <= current {
            return Ok(None);
        }
        let directory = if locale == "en_US" {
            "release".to_owned()
        } else {
            format!("release/{locale}")
        };
        let filename = format!("wordpress-{}.zip", offer.version);
        let url = format!("https://downloads.wordpress.org/{directory}/{filename}");
        if offer.download != url {
            return Err(unverified());
        }
        let checksum = self.fetch(&format!("{url}.sha1"), "checksum", 8192).await?;
        let expected = std::io::read_to_string(checksum).map_err(fs_error)?;
        let expected = checksum_for(&expected, &filename, 40).ok_or_else(unverified)?;
        let source = self.source(Some(update), &url).await?;
        let expected = expected.to_owned();
        let deadline = self.deadline;
        let source = spawn_blocking(move || -> Result<File, ResponseError> {
            let mut source = source;
            let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
            let mut buffer = [0; 32 * 1024];
            loop {
                check_deadline(deadline)?;
                let count = source.read(&mut buffer).map_err(fs_error)?;
                if count == 0 {
                    break;
                }
                digest.update(&buffer[..count]);
            }
            if !HEXLOWER
                .encode(digest.finish().as_ref())
                .eq_ignore_ascii_case(&expected)
            {
                return Err(unverified());
            }
            Ok(source)
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        vendor_readable(&source)?;
        let entries = self.inspect(&["core"]).await?;
        self.extract("wordpress", update.site.owner).await?;
        Ok(Some((
            serde_json::from_slice(&entries).map_err(|_| unverified())?,
            offer.version.clone(),
        )))
    }

    pub async fn litespeed(&mut self, owner: Owner) -> Result<(), ResponseError> {
        let offer = self.plugin_info("litespeed-cache").await?;
        self.plugin(None, owner, &offer).await
    }

    pub async fn plugin_info(&mut self, slug: &str) -> Result<PluginOffer, ResponseError> {
        let info = self.extension_info("plugins", "plugin", slug).await?;
        Ok(PluginOffer {
            name: info.slug,
            file: None,
            update_version: info.version,
            update_package: Some(info.download_link),
        })
    }

    async fn extension_info(
        &mut self,
        section: &str,
        kind: &str,
        slug: &str,
    ) -> Result<ExtensionInfo, ResponseError> {
        if !validate::wordpress_slug(slug) {
            return Err(unverified());
        }
        let info: ExtensionInfo = self.metadata(&format!(
            "https://api.wordpress.org/{section}/info/1.2/?action={kind}_information&request%5Bslug%5D={slug}"
        )).await?;
        if info.slug != slug || !package_version(&info.version) {
            return Err(unverified());
        }
        Ok(info)
    }

    pub async fn theme(
        &mut self,
        update: Option<&mut Update<'_>>,
        owner: Owner,
        slug: &str,
        offer: Option<(&str, &str)>,
    ) -> Result<(), ResponseError> {
        let info = self.extension_info("themes", "theme", slug).await?;
        let url = format!(
            "https://downloads.wordpress.org/theme/{slug}.{}.zip",
            info.version
        );
        if info.download_link != url
            || offer.is_some_and(|(version, package)| version != info.version || package != url)
        {
            return Err(unverified());
        }

        // The WordPress.org archive endpoint publishes its hexadecimal MD5 in
        // Content-MD5. Fetch it independently of the account's archive download.
        let mut head = self.workspace.staging_file("headers").map_err(fs_error)?;
        let mut command = fetch_command(
            &url,
            head.try_clone().map_err(fs_error)?,
            ARCHIVE_LIMIT,
            VENDOR_DOWNLOAD_OWNER,
            false,
        );
        command.argv.insert(2, "--head".into());
        // Curl applies its size check to Content-Length even for HEAD.
        if let Some((_, file_limit)) = &mut command.output {
            *file_limit = HEAD_LIMIT;
        }
        command
            .run(self.ops, self.deadline, &self.unit, &mut self.unsettled)
            .await?;
        head.rewind().map_err(fs_error)?;
        let headers = std::io::read_to_string(head.take(HEAD_LIMIT + 1)).map_err(fs_error)?;
        if headers.len() as u64 > HEAD_LIMIT {
            return Err(unverified());
        }
        let checksum = theme_checksum(&headers).ok_or_else(unverified)?;

        let source = self.source(update, &url).await?;
        vendor_readable(&source)?;
        self.inspect(&["theme", slug, &info.version, checksum])
            .await?;
        self.extract("", owner).await
    }

    pub async fn plugin(
        &mut self,
        update: Option<&mut Update<'_>>,
        owner: Owner,
        offer: &PluginOffer,
    ) -> Result<(), ResponseError> {
        let url = offer.url()?;
        // The version is a path segment. Encode '+' so all proxies preserve it.
        let version = offer.update_version.replace('+', "%2B");
        let manifest = format!(
            "https://downloads.wordpress.org/plugin-checksums/{}/{version}.json",
            offer.name
        );
        let checksum = self.fetch(&manifest, "checksum", METADATA_LIMIT).await?;
        let source = self.source(update, url).await?;
        vendor_readable(&checksum)?;
        vendor_readable(&source)?;
        let checksum = self.workspace.path("checksum").map_err(fs_error)?;
        self.inspect(&[
            "plugin",
            &offer.name,
            &offer.update_version,
            checksum.to_str().ok_or_else(unverified)?,
        ])
        .await?;
        self.extract("", owner).await
    }

    async fn source(
        &mut self,
        update: Option<&mut Update<'_>>,
        url: &str,
    ) -> Result<File, ResponseError> {
        let Some(update) = update else {
            return self.fetch(url, "source.zip", ARCHIVE_LIMIT).await;
        };
        let mut raw = self.workspace.staging_file("download").map_err(fs_error)?;
        let command = fetch_command(
            url,
            raw.try_clone().map_err(fs_error)?,
            ARCHIVE_LIMIT,
            update.site.owner,
            false,
        );
        update.run_scoped(command).await?;
        // The site's curl only sees this raw descriptor. Verify and extract a
        // separate inode that the site UID was never able to open for writing.
        let mut source = self
            .workspace
            .staging_file("source.zip")
            .map_err(fs_error)?;
        let deadline = self.deadline;
        spawn_blocking(move || -> Result<File, ResponseError> {
            raw.rewind().map_err(fs_error)?;
            let mut size = 0;
            let mut buffer = [0; 32 * 1024];
            loop {
                check_deadline(deadline)?;
                let count = raw.read(&mut buffer).map_err(fs_error)?;
                if count == 0 {
                    break;
                }
                size += count as u64;
                if size > ARCHIVE_LIMIT {
                    return Err(unverified());
                }
                source.write_all(&buffer[..count]).map_err(fs_error)?;
            }
            if size == 0 {
                return Err(unverified());
            }
            source.rewind().map_err(fs_error)?;
            Ok(source)
        })
        .await
        .map_err(|error| fs_error(error.into()))?
    }

    async fn extract(&mut self, root: &str, owner: Owner) -> Result<(), ResponseError> {
        let archive = self.workspace.path("source.zip").map_err(fs_error)?;
        let payload = self.workspace.path("payload").map_err(fs_error)?;
        let command = ScopedCommand {
            slice: "system.slice".to_owned(),
            workdir: &payload,
            home: Path::new("/nonexistent"),
            owner: VENDOR_DOWNLOAD_OWNER,
            argv: vec![
                "/usr/bin/env".into(),
                "LC_ALL=C.UTF-8".into(),
                "/usr/bin/unzip".into(),
                "-q".into(),
                "-n".into(),
                archive.into_os_string(),
            ],
            input: None,
            input_file: None,
            output: None,
            seconds: 30,
            memory: 128,
            cleanup_timeout: Duration::from_secs(10),
        };
        command
            .run(self.ops, self.deadline, &self.unit, &mut self.unsettled)
            .await?;
        self.inspect(&["extracted", payload.to_str().ok_or_else(unverified)?])
            .await?;
        let tree = open_directory(
            &self.workspace.payload().map_err(fs_error)?,
            Path::new(root),
        )
        .map_err(fs_error)?;
        let workspace = self.workspace.clone();
        let deadline = self.deadline;
        spawn_blocking(move || prepare_update_tree(&workspace, &tree, owner, deadline))
            .await
            .map_err(|error| fs_error(error.into()))?
            .map_err(fs_error)
    }

    async fn metadata<T: DeserializeOwned>(&mut self, url: &str) -> Result<T, ResponseError> {
        let file = self.fetch(url, "metadata", METADATA_LIMIT).await?;
        serde_json::from_reader(file).map_err(|_| unverified())
    }

    async fn fetch(&mut self, url: &str, name: &str, limit: u64) -> Result<File, ResponseError> {
        let mut file = self.workspace.staging_file(name).map_err(fs_error)?;
        let command = fetch_command(
            url,
            file.try_clone().map_err(fs_error)?,
            limit,
            VENDOR_DOWNLOAD_OWNER,
            false,
        );
        command
            .run(self.ops, self.deadline, &self.unit, &mut self.unsettled)
            .await?;
        let len = file.metadata().map_err(fs_error)?.len();
        if len == 0 || len > limit {
            return Err(unverified());
        }
        file.rewind().map_err(fs_error)?;
        Ok(file)
    }

    async fn inspect(&mut self, arguments: &[&str]) -> Result<Vec<u8>, ResponseError> {
        let source = self.workspace.path("source.zip").map_err(fs_error)?;
        let script = PACKAGE_CHECKS.trim_start_matches("<?php");
        let argv = [
            "/usr/bin/php",
            "-n",
            "-d",
            "extension=zip",
            "-r",
            script,
            "--",
            arguments[0],
        ]
        .map(OsString::from)
        .into_iter()
        .chain([source.into_os_string()])
        .chain(arguments[1..].iter().map(OsString::from))
        .collect();
        let command = ScopedCommand {
            slice: "system.slice".to_owned(),
            workdir: Path::new("/"),
            home: Path::new("/nonexistent"),
            owner: VENDOR_DOWNLOAD_OWNER,
            argv,
            input: None,
            input_file: None,
            output: None,
            seconds: 20,
            memory: 128,
            cleanup_timeout: Duration::from_secs(10),
        };
        let result = command
            .run(self.ops, self.deadline, &self.unit, &mut self.unsettled)
            .await?;
        Ok(result.stdout)
    }
}

fn package_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version.as_bytes()[0].is_ascii_alphanumeric()
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

fn theme_checksum(headers: &str) -> Option<&str> {
    let mut checksums = headers.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-md5")
            .then_some(value.trim())
    });
    let checksum = checksums.next()?;
    (checksums.next().is_none()
        && checksum.len() == 32
        && checksum.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then_some(checksum)
}

impl Drop for Vendor<'_> {
    fn drop(&mut self) {
        if !self.unsettled && !self.retain {
            super::discard(self.workspace.clone());
        }
    }
}

fn vendor_readable(file: &File) -> Result<(), ResponseError> {
    file.set_permissions(fs::Permissions::from_mode(0o444))
        .map_err(fs_error)
}

pub(super) fn release_version(value: &str) -> Option<Vec<u32>> {
    if value.len() > 32 {
        return None;
    }
    let mut parts = value
        .split('.')
        .map(|part| {
            (!part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
        })
        .collect::<Option<Vec<_>>>()?;
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

fn unverified() -> ResponseError {
    ResponseError::new(
        ErrorCode::CommandFailed,
        "WordPress vendor package could not be verified",
    )
}

fn same_series(installed: &str, offered: &str) -> bool {
    offered.split('.').take(2).eq(installed.split('.').take(2))
}
