use super::*;
use time::OffsetDateTime;

const STAGING_ROOT: &str = "/var/lib/lpanel-agent/acme/staging";

impl FsRoot {
    pub(crate) fn http_challenges(&self) -> io::Result<HttpChallenges> {
        // nginx resolves the same path independently, so every parent must
        // protect its directory entries from modification by unprivileged UIDs.
        let mut directory = self.root.try_clone()?;
        check_directory(&directory, 0o022)?;
        for name in ["var", "lib", "lpanel-acme", ".well-known", "acme-challenge"] {
            directory = openat(&directory, name, DIRECTORY, Mode::empty())?.into();
            check_directory(&directory, 0o022)?;
            if directory.metadata()?.mode() & 0o001 == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "ACME webroot must be traversable by nginx",
                ));
            }
        }
        Ok(HttpChallenges {
            directory,
            tokens: Vec::new(),
        })
    }

    pub(crate) fn stage_acme_certificate(
        &self,
        fullchain: &[u8],
        private_key: &[u8],
        expires_at: OffsetDateTime,
    ) -> io::Result<StagedCertificate> {
        let parent = self.private_directory(Path::new(STAGING_ROOT))?;
        let directory = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(directory_path(&parent))?;
        let staged = StagedCertificate {
            directory,
            _parent: parent,
            expires_at,
        };
        for (name, bytes) in [("fullchain.pem", fullchain), ("privkey.pem", private_key)] {
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(staged.directory.path().join(name))?;
            file.set_permissions(Permissions::from_mode(0o600))?;
            file.write_all(bytes)?;
        }
        Ok(staged)
    }
}

pub(crate) struct HttpChallenges {
    directory: File,
    tokens: Vec<String>,
}

impl HttpChallenges {
    pub(crate) fn publish(&mut self, token: &str, key_authorization: &str) -> io::Result<()> {
        // RFC 8555 HTTP-01 tokens are unpadded base64url. Keep the name to a
        // single filesystem component within Linux's filename limit.
        if !(22..=255).contains(&token.len())
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ACME HTTP-01 token",
            ));
        }
        let target = Target {
            directory: self.directory.try_clone()?,
            name: token.into(),
        };
        let staging = target.staging_dir()?;
        let mut temporary = tempfile::NamedTempFile::new_in(staging.path())?;
        temporary.write_all(key_authorization.as_bytes())?;
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(0o644))?;
        temporary
            .persist_noclobber(target.entry_path())
            .map_err(|error| error.error)?;
        self.tokens.push(token.to_owned());
        Ok(())
    }

    pub(crate) fn clear(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        self.tokens.retain(|token| {
            match unlinkat(&self.directory, token.as_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => false,
                Err(error) => {
                    result = Err(error.into());
                    true
                }
            }
        });
        result
    }
}

impl Drop for HttpChallenges {
    fn drop(&mut self) {
        if let Err(error) = self.clear() {
            tracing::warn!(%error, "failed to remove ACME HTTP-01 challenges");
        }
    }
}

/// A private staging directory with one certificate and its key. Dropping the
/// handle discards both files. The parent descriptor remains open until then.
pub struct StagedCertificate {
    directory: tempfile::TempDir,
    _parent: File,
    pub(crate) expires_at: OffsetDateTime,
}

impl StagedCertificate {
    pub fn open_fullchain(&self) -> io::Result<File> {
        File::open(self.directory.path().join("fullchain.pem"))
    }

    pub fn open_private_key(&self) -> io::Result<File> {
        File::open(self.directory.path().join("privkey.pem"))
    }
}
