use std::{
    ffi::OsString,
    fs as std_fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use lpanel_proto::{ErrorCode, ResponseError};

use super::{env_arg, fs_error};
use crate::{fs_root::FsRoot, site};

pub(super) const SCHEDULE_ARGV: [&str; 4] = [
    "/usr/bin/php",
    "artisan",
    "schedule:run",
    "--no-interaction",
];
pub(super) fn is_schedule(argv: &[String]) -> bool {
    argv.iter().map(String::as_str).eq(SCHEDULE_ARGV)
}

pub(super) fn legacy_queue(argv: &[String]) -> bool {
    argv.iter()
        .take(3)
        .map(String::as_str)
        .eq(["/usr/bin/php", "artisan", "queue:work"])
}

pub(super) fn require_git(fs: &FsRoot) -> Result<(), ResponseError> {
    if executable(fs, Path::new("/usr/bin/git")) {
        return Ok(());
    }
    Err(ResponseError::new(
        ErrorCode::Conflict,
        "Laravel requires /usr/bin/git. Install the distro's git package before retrying.",
    ))
}

fn executable(fs: &FsRoot, path: &Path) -> bool {
    fs.open_trusted_file(path, 0o022)
        .and_then(|file| file.metadata())
        .is_ok_and(|metadata| metadata.permissions().mode() & 0o001 != 0)
}

#[derive(PartialEq, Eq)]
pub(super) struct Php {
    pub version: String,
    program: String,
    ini: PathBuf,
    scan: OsString,
}

impl Php {
    pub fn for_site(fs: &FsRoot, user: &str) -> Result<Self, ResponseError> {
        let version = site::active_app_php_version(fs, user)?;
        Self::for_version(fs, version)
    }

    pub fn for_version(fs: &FsRoot, version: String) -> Result<Self, ResponseError> {
        let program = format!("/usr/bin/php{version}");
        let ini = format!("/etc/php/{version}/fpm/php.ini");
        let scan = format!("/etc/php/{version}/fpm/conf.d");
        if !executable(fs, Path::new(&program))
            || fs.open_trusted_file(Path::new(&ini), 0o022).is_err()
            || fs.trusted_directory(Path::new(&scan)).is_err()
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!("Laravel requires PHP {version} CLI and the site's FPM configuration"),
            ));
        }
        // Pass the FPM INI and module directory explicitly so Composer checks
        // the site's platform even when the default CLI has different modules.
        let config = std_fs::canonicalize(fs.system_path("/etc/php"))
            .map_err(fs_error)?
            .join(&version)
            .join("fpm");
        Ok(Self {
            version,
            program,
            ini: config.join("php.ini"),
            scan: env_arg("PHP_INI_SCAN_DIR=", &config.join("conf.d")),
        })
    }

    pub fn command(&self) -> [OsString; 3] {
        [
            self.program.as_str().into(),
            "-c".into(),
            self.ini.clone().into_os_string(),
        ]
    }

    pub fn scope_command(&self) -> impl Iterator<Item = OsString> {
        ["/usr/bin/env".into(), self.scan.clone()]
            .into_iter()
            .chain(self.command())
    }

    pub fn systemd_env(&self) -> OsString {
        let mut arg = OsString::from("--setenv=");
        arg.push(&self.scan);
        arg
    }
}
