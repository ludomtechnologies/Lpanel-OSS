use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions, Permissions},
    io::{self, Read, Seek},
    mem::MaybeUninit,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path},
    time::Duration,
};

use data_encoding::HEXLOWER;
use landlock::{AccessFs, make_bitflags};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, ResolveFlag, openat2},
    sys::stat::{Mode, mkdirat, umask},
    unistd::{getegid, geteuid},
};
use ring::digest::{Context, SHA256};
use rustix::fs::{RawDir, RenameFlags, XattrFlags, fgetxattr, fsetxattr, renameat_with};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::time::Instant;

use crate::{
    command::{Command, CommandRunner, RealRunner},
    files::{ACCOUNT_FILE_ACCESS, ACCOUNT_FILE_READ, confine},
    fs_root::directory_path,
    php_versions::image_package::BINARIES,
};

const MAX_ENTRIES: u32 = 25_000;
pub(super) const CURSOR_LIMIT: usize = 32 * 1024;
const MAX_IMAGES: u32 = 200;
const MAX_DEPTH: usize = 16;
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_INPUT: u64 = 256 * 1024 * 1024;
const CODEC_TIME: Duration = Duration::from_secs(5);
const WORK_TIME: Duration = Duration::from_secs(65);
const BACKUPS: &str = ".lpanel-image-originals";
const ACCESS_ACL: &str = "system.posix_acl_access";
const VARIANT_SUFFIX: &str = ".lpanel-webp-v2";
const VARIANT_MARKER: &str = "user.lpanel.image-webp";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Summary {
    dry_run: bool,
    examined: u32,
    optimized: u32,
    webp: u32,
    skipped: u32,
    saved_bytes: u64,
    webp_bytes: u64,
    partial: bool,
    pub(super) next_offset: Option<u32>,
    originals: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame {
    name: Vec<u8>,
    device: u64,
    inode: u64,
    cookie: u64,
}

impl Frame {
    fn new(name: &OsStr, meta: &std::fs::Metadata) -> Self {
        Self {
            name: name.as_encoded_bytes().to_vec(),
            device: meta.dev(),
            inode: meta.ino(),
            cookie: 0,
        }
    }

    fn matches(&self, meta: &std::fs::Metadata) -> bool {
        self.device == meta.dev() && self.inode == meta.ino()
    }

    pub(super) fn valid(frames: &[Self]) -> bool {
        !frames.is_empty()
            && frames.len() <= MAX_DEPTH + 1
            && frames[0].name.is_empty()
            && frames[1..].iter().all(|frame| {
                !frame.name.is_empty()
                    && frame.name.len() <= 255
                    && !frame.name.starts_with(b".")
                    && !frame.name.contains(&b'/')
                    && !frame.name.contains(&0)
            })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Batch {
    pub(super) summary: Summary,
    pub(super) cursor: Vec<Frame>,
}

struct Optimizer<'a> {
    runner: &'a dyn CommandRunner,
    scratch: &'a Path,
    backups: Option<&'a File>,
    generate_webp: bool,
    deadline: Instant,
    entries: u32,
    cursor: Vec<Frame>,
    stopped: bool,
    input_bytes: u64,
    summary: Summary,
}

#[derive(Clone, Copy)]
enum Image {
    Jpeg,
    Png,
}

impl Image {
    fn identify(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
            Some(Self::Jpeg)
        } else if ext.eq_ignore_ascii_case("png") {
            Some(Self::Png)
        } else {
            None
        }
    }

    fn valid(self, bytes: &[u8]) -> bool {
        match self {
            Self::Jpeg => bytes.starts_with(&[0xff, 0xd8, 0xff]),
            Self::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        }
    }

    fn filename(self) -> &'static str {
        match self {
            Self::Jpeg => "image.jpg",
            Self::Png => "image.png",
        }
    }
}

fn invalid() -> io::Error {
    io::Error::other("Invalid image worker invocation or site directory.")
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn std::error::Error>> {
    let [home, domain, relative, device, inode, dry_run, webp]: [OsString; 7] =
        args.collect::<Vec<_>>().try_into().map_err(|_| invalid())?;
    let dry_run = dry_run
        .to_str()
        .and_then(|text| text.parse::<bool>().ok())
        .ok_or_else(invalid)?;
    let webp = webp
        .to_str()
        .and_then(|text| text.parse::<bool>().ok())
        .ok_or_else(invalid)?;
    let domain = domain.to_str().ok_or_else(invalid)?;
    let home = Path::new(&home);
    let relative = Path::new(&relative);
    let uid = geteuid().as_raw();
    let gid = getegid().as_raw();
    if uid < 1000
        || gid < 1000
        || !home.is_absolute()
        || lpanel_proto::validate::normalize_domain(domain)
            .ok()
            .as_deref()
            != Some(domain)
        || relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(invalid().into());
    }
    umask(Mode::S_IRWXG | Mode::S_IRWXO);
    let home = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(home)?;
    let root = directory(&home, &Path::new("web").join(domain).join(relative))?;
    let root_meta = root.metadata()?;
    if ![&home.metadata()?, &root_meta]
        .into_iter()
        .all(|meta| meta.uid() == uid && meta.gid() == gid)
        || Some(root_meta.dev()) != device.to_str().and_then(|text| text.parse::<u64>().ok())
        || Some(root_meta.ino()) != inode.to_str().and_then(|text| text.parse::<u64>().ok())
    {
        return Err(invalid().into());
    }

    let mut cursor = Vec::new();
    io::stdin()
        .take(CURSOR_LIMIT as u64 + 1)
        .read_to_end(&mut cursor)?;
    if cursor.len() > CURSOR_LIMIT {
        return Err(invalid().into());
    }
    let cursor = if cursor.is_empty() {
        vec![Frame::new(OsStr::new(""), &root_meta)]
    } else {
        let frames: Vec<Frame> = serde_json::from_slice(&cursor)?;
        if !Frame::valid(&frames) || !frames[0].matches(&root_meta) {
            return Err(invalid().into());
        }
        frames
    };

    let scratch = tempfile::tempdir_in("/tmp")?;
    let scratch_directory = File::open(scratch.path())?;
    let usr = File::open("/usr")?;
    let backup_directory = if dry_run {
        None
    } else {
        let base = make_dir(&home, OsStr::new(BACKUPS))?;
        Some(make_dir(&base, OsStr::new(domain))?)
    };
    let backup = backup_directory
        .as_ref()
        .map(|parent| TempDir::with_prefix_in("run-", directory_path(parent)))
        .transpose()?;
    if let Some(parent) = &backup_directory {
        parent.sync_all()?;
    }
    let backup_dir = backup
        .as_ref()
        .map(|dir| File::open(dir.path()))
        .transpose()?;

    let mut permissions = vec![
        (
            &root,
            if dry_run {
                ACCOUNT_FILE_READ
            } else {
                ACCOUNT_FILE_ACCESS
            },
        ),
        (&scratch_directory, ACCOUNT_FILE_ACCESS),
        (
            &usr,
            ACCOUNT_FILE_READ.union_c(make_bitflags!(AccessFs::{Execute})),
        ),
    ];
    if let Some(directory) = &backup_directory {
        permissions.push((directory, ACCOUNT_FILE_ACCESS));
    }
    confine(permissions)?;
    let mut optimizer = Optimizer {
        runner: &RealRunner,
        scratch: scratch.path(),
        backups: backup_dir.as_ref(),
        generate_webp: webp,
        deadline: Instant::now() + WORK_TIME,
        entries: 0,
        cursor,
        stopped: false,
        input_bytes: 0,
        summary: Summary {
            dry_run,
            ..Summary::default()
        },
    };
    // Keep the backup directory even if a later image fails or the service is interrupted.
    let backup = backup.map(TempDir::keep);
    optimizer.walk(&root, Path::new(""), 0).await?;
    if let Some(path) = backup
        && let Some(run) = path.file_name()
        && std::fs::remove_dir(&path).is_err()
    {
        optimizer.summary.originals = Some(
            Path::new(BACKUPS)
                .join(domain)
                .join(run)
                .to_string_lossy()
                .into_owned(),
        );
    }
    serde_json::to_writer(
        io::stdout().lock(),
        &Batch {
            summary: optimizer.summary,
            cursor: optimizer.cursor,
        },
    )?;
    Ok(())
}

fn open_entry(parent: &File, name: &Path, flags: OFlag) -> nix::Result<File> {
    openat2(
        parent,
        name,
        OpenHow::new().flags(flags | OFlag::O_CLOEXEC).resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_XDEV
                | ResolveFlag::RESOLVE_NO_SYMLINKS,
        ),
    )
    .map(File::from)
}

fn directory(parent: &File, name: &Path) -> io::Result<File> {
    Ok(open_entry(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY,
    )?)
}

fn make_dir(parent: &File, name: &OsStr) -> io::Result<File> {
    match mkdirat(parent, name, Mode::S_IRWXU) {
        Ok(()) => parent.sync_all()?,
        Err(Errno::EEXIST) => (),
        Err(error) => return Err(error.into()),
    }
    let dir = directory(parent, Path::new(name))?;
    let meta = dir.metadata()?;
    if meta.uid() != geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The original image backup directory must be private.",
        ));
    }
    Ok(dir)
}

fn backup_parent(root: &File, path: &Path) -> io::Result<File> {
    let mut parent = root.try_clone()?;
    for name in path.components() {
        parent = make_dir(&parent, name.as_os_str())?;
    }
    Ok(parent)
}

impl Optimizer<'_> {
    fn processing_limit(&self) -> bool {
        self.summary.examined >= MAX_IMAGES
            || self.input_bytes >= MAX_INPUT
            || self.deadline.saturating_duration_since(Instant::now()) <= 2 * CODEC_TIME
    }

    async fn walk(&mut self, dir: &File, relative: &Path, depth: usize) -> io::Result<()> {
        // A saved parent cookie already points beyond its selected child.
        // Resume that child first, provided its name still pins the same inode.
        if let Some(frame) = self.cursor.get(depth + 1) {
            let name = OsString::from_vec(frame.name.clone());
            let name = Path::new(&name);
            match directory(dir, name) {
                Ok(child) if frame.matches(&child.metadata()?) => {
                    Box::pin(self.walk(&child, &relative.join(name), depth + 1)).await?;
                    if self.stopped {
                        return Ok(());
                    }
                }
                _ => {
                    self.cursor.truncate(depth + 1);
                    self.summary.skipped += 1;
                }
            }
        }

        let stream = directory(dir, Path::new("."))?;
        rustix::fs::seek(
            &stream,
            rustix::fs::SeekFrom::Start(self.cursor[depth].cookie),
        )?;
        let mut buffer = [MaybeUninit::uninit(); 8192];
        let mut entries = RawDir::new(&stream, &mut buffer);
        while let Some(entry) = entries.next() {
            let entry = entry?;
            if self.entries >= MAX_ENTRIES || self.processing_limit() {
                self.stop();
                return Ok(());
            }
            self.entries += 1;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            let next = entry.next_entry_cookie();
            if name.as_encoded_bytes().starts_with(b".") {
                self.cursor[depth].cookie = next;
                continue;
            }
            let name = Path::new(name);
            let file = match open_entry(dir, name, OFlag::O_PATH) {
                Ok(file) => file,
                Err(
                    Errno::ENOENT | Errno::EACCES | Errno::ELOOP | Errno::EXDEV | Errno::EAGAIN,
                ) => {
                    self.summary.skipped += 1;
                    self.cursor[depth].cookie = next;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let meta = file.metadata()?;
            if meta.is_dir() {
                self.cursor[depth].cookie = next;
                if depth >= MAX_DEPTH {
                    self.summary.partial = true;
                    self.summary.skipped += 1;
                } else if let Ok(child) = directory_entry(dir, name, &meta) {
                    self.cursor.push(Frame::new(name.as_os_str(), &meta));
                    Box::pin(self.walk(&child, &relative.join(name), depth + 1)).await?;
                    if self.stopped {
                        return Ok(());
                    }
                } else {
                    self.summary.skipped += 1;
                }
            } else if let Some(kind) = Image::identify(name) {
                if !meta.is_file()
                    || meta.nlink() != 1
                    || meta.uid() != geteuid().as_raw()
                    || meta.gid() != getegid().as_raw()
                    || meta.len() > MAX_FILE
                {
                    self.summary.skipped += 1;
                } else {
                    if self.input_bytes + meta.len() > MAX_INPUT {
                        self.stop();
                        return Ok(());
                    }
                    self.summary.examined += 1;
                    self.input_bytes += meta.len();
                    match self.process(dir, relative, name, kind, file).await {
                        Ok(true) => (),
                        Ok(false) => self.summary.skipped += 1,
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                            ) =>
                        {
                            for filename in [kind.filename(), "image.webp"] {
                                match std::fs::remove_file(self.scratch.join(filename)) {
                                    Ok(()) => (),
                                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                                    Err(error) => return Err(error),
                                }
                            }
                            self.summary.skipped += 1;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            self.cursor[depth].cookie = next;
        }
        self.cursor.pop();
        Ok(())
    }

    fn stop(&mut self) {
        self.stopped = true;
        self.summary.partial = true;
    }

    async fn codec(&self, program: &str, args: &[&str]) -> bool {
        let command = Command::new(program, CODEC_TIME)
            .clear_environment()
            .working_directory(self.scratch.to_owned())
            .args(args.iter().copied());
        self.runner
            .run(&command)
            .await
            .is_ok_and(|output| output.status.success())
    }

    async fn process(
        &mut self,
        dir: &File,
        relative: &Path,
        name: &Path,
        kind: Image,
        source: File,
    ) -> io::Result<bool> {
        let meta = source.metadata()?;
        let mut original = File::open(directory_path(&source))?;
        let mut header = [0; 8];
        if original.read_exact(&mut header).is_err() || !kind.valid(&header) {
            return Ok(false);
        }
        original.rewind()?;
        let filename = kind.filename();
        let scratch_image = self.scratch.join(filename);
        let mut staged = File::create_new(&scratch_image)?;
        let count = io::copy(&mut (&mut original).take(meta.len() + 1), &mut staged)?;
        drop(staged);
        if count != meta.len() || !same_file(dir, name, &meta) {
            std::fs::remove_file(scratch_image)?;
            return Ok(false);
        }
        let original_digest = self
            .backups
            .map(|_| file_digest(File::open(&scratch_image)?))
            .transpose()?;
        let compressed = match kind {
            Image::Jpeg => self.codec(BINARIES[0], &["--quiet", "--", filename]).await,
            Image::Png => self.codec(BINARIES[1], &["-quiet", "-o2", filename]).await,
        };
        if !compressed {
            if scratch_image.exists() {
                std::fs::remove_file(scratch_image)?;
            }
            return Ok(false);
        }
        let mut output = File::open(&scratch_image)?;
        let length = output.metadata()?.len();
        let mut header = [0; 8];
        let valid = output.read_exact(&mut header).is_ok() && kind.valid(&header);
        output.rewind()?;
        if !valid || !same_file(dir, name, &meta) {
            std::fs::remove_file(scratch_image)?;
            return Ok(false);
        }

        let mut served_source = meta.clone();
        let use_output = length < meta.len();
        if use_output {
            if let (Some(backups), Some(digest)) = (self.backups, original_digest) {
                let parent = backup_parent(backups, relative)?;
                original.sync_all()?;
                let Some(published) = publish(
                    dir,
                    name,
                    &mut output,
                    length,
                    &original,
                    Some(Replacement {
                        backup: &parent,
                        expected: &meta,
                        digest: Some(digest),
                    }),
                    None,
                )?
                else {
                    std::fs::remove_file(scratch_image)?;
                    return Ok(false);
                };
                served_source = published;
            }
            self.summary.optimized += 1;
            self.summary.saved_bytes += meta.len() - length;
        }

        if self.generate_webp {
            if !use_output {
                // The codec may have rewritten a same-size or larger image.
                // Generate the variant from the bytes that stay at the URL.
                original.rewind()?;
                let mut restored = File::create(&scratch_image)?;
                if io::copy(&mut (&mut original).take(meta.len() + 1), &mut restored)? != meta.len()
                    || !same_file(dir, name, &meta)
                {
                    std::fs::remove_file(scratch_image)?;
                    return Ok(false);
                }
            }
            let variant = WebpSource {
                kind,
                len: length.min(meta.len()),
                digest: file_digest(File::open(&scratch_image)?)?,
            };
            self.webp(
                dir,
                &relative.join(name),
                &served_source,
                &original,
                &variant,
            )
            .await?;
        }
        std::fs::remove_file(scratch_image)?;
        Ok(true)
    }

    async fn webp(
        &mut self,
        dir: &File,
        relative: &Path,
        source: &std::fs::Metadata,
        permissions: &File,
        input: &WebpSource,
    ) -> io::Result<()> {
        let original = Path::new(relative.file_name().ok_or_else(invalid)?);
        let mut name = OsString::from(".");
        name.push(original.as_os_str());
        name.push(VARIANT_SUFFIX);
        if name.as_encoded_bytes().len() > 255 {
            self.summary.skipped += 1;
            return Ok(());
        }
        let name = Path::new(&name);
        let previous = match previous_variant(dir, name) {
            Ok(previous) => previous,
            Err(_) => {
                self.summary.skipped += 1;
                return Ok(());
            }
        };
        let filename = input.kind.filename();
        let args = match input.kind {
            Image::Jpeg => [
                "-quiet",
                "-metadata",
                "all",
                "-q",
                "82",
                filename,
                "-o",
                "image.webp",
            ],
            Image::Png => [
                "-quiet",
                "-metadata",
                "all",
                "-lossless",
                "-exact",
                filename,
                "-o",
                "image.webp",
            ],
        };
        let webp_path = self.scratch.join("image.webp");
        if self.codec(BINARIES[2], &args).await {
            let mut variant = File::open(&webp_path)?;
            let variant_len = variant.metadata()?.len();
            let mut header = [0; 12];
            if variant_len < input.len
                && variant.read_exact(&mut header).is_ok()
                && &header[..4] == b"RIFF"
                && &header[8..] == b"WEBP"
                && same_file(dir, original, source)
            {
                variant.rewind()?;
                let saved = if let Some(backups) = self.backups {
                    let parent =
                        backup_parent(backups, relative.parent().unwrap_or(Path::new("")))?;
                    publish(
                        dir,
                        name,
                        &mut variant,
                        variant_len,
                        permissions,
                        previous.as_ref().map(|old| Replacement {
                            backup: &parent,
                            expected: old,
                            digest: None,
                        }),
                        Some(&input.digest),
                    )?
                    .is_some()
                } else {
                    true
                };
                if saved {
                    self.summary.webp += 1;
                    self.summary.webp_bytes += variant_len;
                }
            }
        }
        if webp_path.exists() {
            std::fs::remove_file(webp_path)?;
        }
        Ok(())
    }
}

fn directory_entry(parent: &File, name: &Path, expected: &std::fs::Metadata) -> io::Result<File> {
    let child = directory(parent, name)?;
    let actual = child.metadata()?;
    if actual.dev() != expected.dev() || actual.ino() != expected.ino() {
        return Err(invalid());
    }
    Ok(child)
}

fn same_file(parent: &File, name: &Path, expected: &std::fs::Metadata) -> bool {
    open_entry(parent, name, OFlag::O_PATH)
        .map_err(io::Error::from)
        .and_then(|file| file.metadata())
        .is_ok_and(|actual| {
            actual.dev() == expected.dev()
                && actual.ino() == expected.ino()
                && actual.nlink() == 1
                && actual.len() == expected.len()
                && actual.mtime() == expected.mtime()
                && actual.mtime_nsec() == expected.mtime_nsec()
                && actual.ctime() == expected.ctime()
                && actual.ctime_nsec() == expected.ctime_nsec()
        })
}

fn previous_variant(dir: &File, path: &Path) -> io::Result<Option<std::fs::Metadata>> {
    let file = match open_entry(dir, path, OFlag::O_PATH) {
        Ok(file) => file,
        Err(Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    if meta.is_file() && meta.uid() == geteuid().as_raw() && meta.nlink() == 1 {
        let file = File::open(directory_path(&file))?;
        let mut marker = [0; 1];
        if fgetxattr(&file, VARIANT_MARKER, &mut marker[..]).is_ok_and(|size| size == 1)
            && marker == [1]
        {
            return Ok(Some(meta));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "The WebP destination is occupied.",
    ))
}

struct WebpSource {
    kind: Image,
    len: u64,
    digest: String,
}

fn file_digest(mut file: File) -> io::Result<String> {
    file.rewind()?;
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 8192];
    let mut limited = (&mut file).take(MAX_FILE + 1);
    loop {
        let read = limited.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    if limited.limit() == 0 {
        return Err(invalid());
    }
    Ok(HEXLOWER.encode(hash.finish().as_ref()))
}

fn copy_permissions(source: &File, target: &File) -> io::Result<()> {
    target.set_permissions(Permissions::from_mode(source.metadata()?.mode() & 0o777))?;
    let mut acl = vec![0; 64 * 1024];
    match fgetxattr(source, ACCESS_ACL, acl.as_mut_slice()) {
        Ok(size) => fsetxattr(target, ACCESS_ACL, &acl[..size], XattrFlags::empty())?,
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

struct Replacement<'a> {
    backup: &'a File,
    expected: &'a std::fs::Metadata,
    digest: Option<String>,
}

fn publish(
    dir: &File,
    name: &Path,
    source: &mut File,
    length: u64,
    permissions: &File,
    replacement: Option<Replacement<'_>>,
    variant_digest: Option<&str>,
) -> io::Result<Option<std::fs::Metadata>> {
    use std::io::Write;

    let stage = replacement.as_ref().map_or(dir, |item| item.backup);
    let mut file = tempfile::Builder::new()
        .prefix(".displaced-")
        .tempfile_in(directory_path(stage))?;
    if let Some(digest) = variant_digest {
        file.write_all(digest.as_bytes())?;
    }
    if io::copy(&mut source.take(length + 1), file.as_file_mut())? != length {
        return Err(io::Error::other(
            "Image output changed while it was being published.",
        ));
    }
    copy_permissions(permissions, file.as_file())?;
    if variant_digest.is_some() {
        fsetxattr(file.as_file(), VARIANT_MARKER, &[1], XattrFlags::empty())?;
    }
    file.as_file().sync_all()?;
    if let Some(replacement) = replacement {
        if !same_file(dir, name, replacement.expected) {
            return Ok(None);
        }
        let (published, path) = file.keep()?;
        let staged = Path::new(path.file_name().ok_or_else(invalid)?);
        return exchange_image(dir, name, replacement, staged, &published);
    }
    let destination = directory_path(dir).join(name);
    let published = match file.persist_noclobber(&destination) {
        Ok(file) => file,
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    dir.sync_all()?;
    Ok(Some(published.metadata()?))
}

fn exchange_image(
    dir: &File,
    name: &Path,
    replacement: Replacement<'_>,
    staged: &Path,
    published: &File,
) -> io::Result<Option<std::fs::Metadata>> {
    let backup = replacement.backup;
    // Persist the staging name before exchanging. The actual displaced inode
    // stays in the private backup even if the service is killed after exchange.
    backup.sync_all()?;
    if let Err(error) = renameat_with(backup, staged, dir, name, RenameFlags::EXCHANGE) {
        let _ = rustix::fs::unlinkat(backup, staged, rustix::fs::AtFlags::empty());
        return if error == rustix::io::Errno::NOENT {
            Ok(None)
        } else {
            Err(error.into())
        };
    }
    let published = published.metadata()?;
    let matched = open_entry(backup, staged, OFlag::O_PATH)
        .map_err(io::Error::from)
        .and_then(|file| {
            let actual = file.metadata()?;
            // A rename updates ctime, so check the actual displaced bytes as
            // well as its inode and mtime for original images.
            let expected = replacement.expected;
            if actual.dev() != expected.dev()
                || actual.ino() != expected.ino()
                || actual.nlink() != 1
                || actual.len() != expected.len()
                || actual.mtime() != expected.mtime()
                || actual.mtime_nsec() != expected.mtime_nsec()
            {
                return Ok(false);
            }
            match &replacement.digest {
                Some(digest) => {
                    Ok(file_digest(File::open(directory_path(&file))?)? == digest.as_str())
                }
                None => Ok(true),
            }
        })
        .unwrap_or(false);
    if !matched {
        if same_file(dir, name, &published) {
            // If another writer wins this race, its entry is exchanged into
            // the private backup as well. Never discard the displaced entry.
            match renameat_with(backup, staged, dir, name, RenameFlags::EXCHANGE) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => (),
                Err(error) => return Err(error.into()),
            }
        }
        backup.sync_all()?;
        dir.sync_all()?;
        return Ok(None);
    }
    // The exchange already saved the original inode. Give that entry its
    // original name without overwriting any backup already there.
    if replacement.digest.is_some() {
        match renameat_with(backup, staged, backup, name, RenameFlags::NOREPLACE) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => (),
            Err(error) => return Err(error.into()),
        }
    }
    backup.sync_all()?;
    dir.sync_all()?;
    Ok(Some(published))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        future::Future,
        os::unix::{fs::symlink, process::ExitStatusExt},
        path::PathBuf,
        pin::Pin,
        process::{ExitStatus, Output},
        sync::Mutex,
    };

    const JPEG: &[u8] = b"\xff\xd8\xfforiginal image data for testing";
    const JPEG_SMALL: &[u8] = b"\xff\xd8\xffsmaller JPEG data";
    const WEBP: &[u8] = b"RIFF....WEBPtest";

    struct FakeCodecs {
        scratch: PathBuf,
        programs: Mutex<Vec<OsString>>,
    }

    impl CommandRunner for FakeCodecs {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(command.timeout, CODEC_TIME);
                self.programs.lock().unwrap().push(command.program.clone());
                if command.program == BINARIES[0] {
                    fs::write(self.scratch.join("image.jpg"), JPEG_SMALL)?;
                } else {
                    assert_eq!(command.program, BINARIES[2]);
                    fs::write(self.scratch.join("image.webp"), WEBP)?;
                }
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout: vec![],
                    stderr: vec![],
                })
            })
        }
    }

    fn optimizer<'a>(
        runner: &'a FakeCodecs,
        backups: Option<&'a File>,
        directory: &File,
    ) -> Optimizer<'a> {
        Optimizer {
            runner,
            scratch: &runner.scratch,
            backups,
            generate_webp: true,
            deadline: Instant::now() + WORK_TIME,
            entries: 0,
            cursor: vec![Frame::new(OsStr::new(""), &directory.metadata().unwrap())],
            stopped: false,
            input_bytes: 0,
            summary: Summary {
                dry_run: backups.is_none(),
                ..Summary::default()
            },
        }
    }

    #[tokio::test]
    async fn dry_run_writes_nothing_and_real_run_backs_up_before_replacing_own_images() {
        let fixture = tempfile::tempdir().unwrap();
        let site = fixture.path().join("site");
        let other = fixture.path().join("other-site");
        let scratch = fixture.path().join("scratch");
        let backup = fixture.path().join("backup");
        for directory in [&site, &other, &scratch, &backup] {
            fs::create_dir(directory).unwrap();
        }
        fs::create_dir(site.join("uploads")).unwrap();
        let image = site.join("uploads/photo.JPG");
        let private = other.join("private.jpg");
        fs::write(&image, JPEG).unwrap();
        let original_inode = fs::metadata(&image).unwrap().ino();
        fs::write(&private, JPEG).unwrap();
        fs::hard_link(&private, site.join("hard.jpg")).unwrap();
        symlink(&other, site.join("linked")).unwrap();
        symlink(&private, site.join("link.jpg")).unwrap();
        let tools = FakeCodecs {
            scratch,
            programs: Mutex::default(),
        };

        let root = File::open(&site).unwrap();
        let mut dry = optimizer(&tools, None, &root);
        dry.walk(&root, Path::new(""), 0).await.unwrap();
        assert_eq!(dry.summary.examined, 1);
        assert_eq!(dry.summary.skipped, 3);
        assert_eq!(
            dry.summary.saved_bytes,
            (JPEG.len() - JPEG_SMALL.len()) as u64
        );
        assert_eq!(fs::read(&image).unwrap(), JPEG);
        assert!(!site.join("uploads/.photo.JPG.lpanel-webp-v2").exists());

        let backups = File::open(&backup).unwrap();
        let mut run = optimizer(&tools, Some(&backups), &root);
        run.walk(&root, Path::new(""), 0).await.unwrap();
        assert_eq!(run.summary.optimized, 1);
        let originals = backup.join("uploads");
        let entries = fs::read_dir(&originals)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "photo.JPG");
        let saved = entries[0].metadata().unwrap();
        assert_eq!(saved.ino(), original_inode);
        assert_eq!(fs::read(entries[0].path()).unwrap(), JPEG);
        assert_eq!(fs::read(&image).unwrap(), JPEG_SMALL);
        let live_bytes = fs::metadata(&image).unwrap().len();
        assert_eq!(run.summary.saved_bytes, dry.summary.saved_bytes);
        assert_eq!(live_bytes + run.summary.saved_bytes, saved.len());
        let record = fs::read(site.join("uploads/.photo.JPG.lpanel-webp-v2")).unwrap();
        assert_eq!(&record[64..], WEBP);
        assert_eq!(
            &record[..64],
            file_digest(File::open(&image).unwrap()).unwrap().as_bytes()
        );

        // A replacement of the same size and with the same mtime must miss.
        let redacted = image.with_extension("tmp");
        fs::write(&redacted, vec![b'r'; JPEG_SMALL.len()]).unwrap();
        File::open(&redacted)
            .unwrap()
            .set_modified(fs::metadata(&image).unwrap().modified().unwrap())
            .unwrap();
        fs::rename(&redacted, &image).unwrap();
        assert_ne!(
            &record[..64],
            file_digest(File::open(&image).unwrap()).unwrap().as_bytes()
        );
        assert_eq!(fs::read(private).unwrap(), JPEG);
        assert_eq!(tools.programs.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn the_batch_has_a_stable_continuation_and_stops_at_its_budget() {
        let fixture = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let tools = FakeCodecs {
            scratch: scratch.path().to_path_buf(),
            programs: Mutex::default(),
        };
        for name in ["z.jpg", "a.jpg", "b.jpg"] {
            fs::write(fixture.path().join(name), JPEG).unwrap();
        }
        let root = File::open(fixture.path()).unwrap();
        let mut first = optimizer(&tools, None, &root);
        first.summary.examined = MAX_IMAGES - 1;
        first.walk(&root, Path::new(""), 0).await.unwrap();
        assert_eq!(first.summary.examined, MAX_IMAGES);
        assert!(first.summary.partial);
        assert!(Frame::valid(&first.cursor));

        let mut next = optimizer(&tools, None, &root);
        next.cursor = first.cursor;
        next.walk(&root, Path::new(""), 0).await.unwrap();
        assert_eq!(next.summary.examined, 2);
        assert!(!next.summary.partial);
        assert!(next.cursor.is_empty());
    }

    #[tokio::test]
    async fn a_scan_resumes_inside_a_directory_past_the_entry_budget() {
        let site = tempfile::tempdir().unwrap();
        let uploads = site.path().join("uploads");
        fs::create_dir(&uploads).unwrap();
        for i in 0..MAX_ENTRIES {
            fs::File::create(uploads.join(format!("file-{i}.txt"))).unwrap();
        }
        let scratch = tempfile::tempdir().unwrap();
        let tools = FakeCodecs {
            scratch: scratch.path().to_path_buf(),
            programs: Mutex::default(),
        };
        let root = File::open(site.path()).unwrap();
        let mut first = optimizer(&tools, None, &root);
        first.walk(&root, Path::new(""), 0).await.unwrap();
        assert_eq!(first.entries, MAX_ENTRIES);
        assert_eq!(first.summary.examined, 0);
        assert!(first.summary.partial);
        assert_eq!(first.cursor.len(), 2);

        let serialized = serde_json::to_vec(&first.cursor).unwrap();
        let mut next = optimizer(&tools, None, &root);
        next.cursor = serde_json::from_slice(&serialized).unwrap();
        next.walk(&root, Path::new(""), 0).await.unwrap();
        assert!(next.entries > 0 && next.entries < 10);
        assert!(!next.summary.partial);
        assert!(next.cursor.is_empty());
    }

    #[test]
    fn an_update_at_exchange_is_restored_instead_of_being_clobbered() {
        let fixture = tempfile::tempdir().unwrap();
        let site = fixture.path().join("site");
        let originals = fixture.path().join("originals");
        fs::create_dir(&site).unwrap();
        fs::create_dir(&originals).unwrap();
        let name = Path::new("photo.jpg");
        let saved = Path::new(".displaced-fixture");
        fs::write(site.join(name), JPEG).unwrap();
        let expected = fs::metadata(site.join(name)).unwrap();
        let digest = file_digest(File::open(site.join(name)).unwrap()).unwrap();
        fs::write(originals.join(saved), JPEG_SMALL).unwrap();
        let published = File::open(originals.join(saved)).unwrap();

        fs::write(site.join("upload"), b"concurrent CMS update").unwrap();
        fs::rename(site.join("upload"), site.join(name)).unwrap();
        let backup = File::open(&originals).unwrap();
        assert!(
            exchange_image(
                &File::open(&site).unwrap(),
                name,
                Replacement {
                    backup: &backup,
                    expected: &expected,
                    digest: Some(digest)
                },
                saved,
                &published,
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(fs::read(site.join(name)).unwrap(), b"concurrent CMS update");
        assert_eq!(fs::read(originals.join(saved)).unwrap(), JPEG_SMALL);
    }

    #[test]
    fn unreadable_image_preserves_committed_results_and_continuation() {
        let fixture = tempfile::tempdir().unwrap();
        let site = fixture.path().join("site");
        let scratch = fixture.path().join("scratch");
        let backups = fixture.path().join("backups");
        for directory in [&site, &scratch, &backups] {
            fs::create_dir(directory).unwrap();
        }
        for directory in ["a", "b", "c"] {
            fs::create_dir(site.join(directory)).unwrap();
            fs::write(site.join(directory).join("photo.jpg"), JPEG).unwrap();
        }
        let worker_site = site.clone();
        let worker_backups = backups.clone();
        // Restrict just the worker thread. This also denies the read when
        // the test runner is root and would bypass ordinary mode bits.
        std::thread::spawn(move || {
            let site = File::open(&worker_site).unwrap();
            let first = File::open(worker_site.join("a")).unwrap();
            let last = File::open(worker_site.join("c")).unwrap();
            let backups = File::open(worker_backups).unwrap();
            let scratch_dir = File::open(&scratch).unwrap();
            confine([
                (&site, AccessFs::ReadDir.into()),
                (&first, ACCOUNT_FILE_ACCESS),
                (&last, ACCOUNT_FILE_ACCESS),
                (&backups, ACCOUNT_FILE_ACCESS),
                (&scratch_dir, ACCOUNT_FILE_ACCESS),
            ])
            .unwrap();
            assert_eq!(
                File::open(worker_site.join("b/photo.jpg"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async {
                let tools = FakeCodecs {
                    scratch,
                    programs: Mutex::default(),
                };
                let mut batch = optimizer(&tools, Some(&backups), &site);
                batch.summary.examined = MAX_IMAGES - 1;
                batch.walk(&site, Path::new(""), 0).await.unwrap();
                assert_eq!(batch.summary.examined, MAX_IMAGES);
                assert!(batch.summary.partial);
                assert!(Frame::valid(&batch.cursor));

                let mut next = optimizer(&tools, Some(&backups), &site);
                next.cursor = batch.cursor;
                next.walk(&site, Path::new(""), 0).await.unwrap();
                assert_eq!(batch.summary.optimized + next.summary.optimized, 2);
                assert_eq!(batch.summary.skipped + next.summary.skipped, 1);
                assert!(!next.summary.partial);
            });
        })
        .join()
        .unwrap();
        assert_eq!(fs::read(site.join("a/photo.jpg")).unwrap(), JPEG_SMALL);
        assert_eq!(fs::read(backups.join("a/photo.jpg")).unwrap(), JPEG);
        assert_eq!(fs::read(site.join("b/photo.jpg")).unwrap(), JPEG);
        assert_eq!(fs::read(site.join("c/photo.jpg")).unwrap(), JPEG_SMALL);
    }
}
