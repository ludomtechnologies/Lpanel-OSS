use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::OsStr,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use ring::digest::{Context, SHA256};
use tar::{Archive, Builder, EntryType, Header};
use tokio::time::Instant;

use super::{DeadlineReader, MAX_PAYLOAD, check_deadline, files, verify_tar_tail};
use crate::fs_root::directory_path;

// The delta is a complete path inventory in traversal order. All directories
// and changed files have normal tar entries. A reference holds the SHA-256 of
// the regular file at the same path in the full backup. Omitted paths were
// absent from the selected snapshot.
const REFERENCE: u8 = b'R';
const MAX_GNU_NAME: u64 = 4096;
const MAX_PATH_BYTES: usize = 32 * 1024 * 1024;

struct SavedFile {
    offset: u64,
    size: u64,
    digest: [u8; 32],
}

#[derive(Default)]
struct Inventory {
    paths: HashMap<PathBuf, bool>,
    path_bytes: usize,
}

impl Inventory {
    fn add(&mut self, path: PathBuf, directory: bool) -> io::Result<()> {
        self.path_bytes += path.as_os_str().len();
        if self.path_bytes > MAX_PATH_BYTES || self.paths.len() >= files::MAX_ENTRIES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && self.paths.get(parent) != Some(&true)
        {
            return Err(invalid("backup entry is missing its parent directory"));
        }
        match self.paths.entry(path) {
            Entry::Vacant(entry) => {
                entry.insert(directory);
                Ok(())
            }
            Entry::Occupied(_) => Err(invalid("duplicate backup path")),
        }
    }
}

pub(super) struct FullFiles {
    file: File,
    entries: HashMap<PathBuf, SavedFile>,
}

impl FullFiles {
    pub(super) fn index(file: File, deadline: Instant) -> io::Result<Self> {
        let mut archive = Archive::new(DeadlineReader(&file, deadline));
        let mut entries = HashMap::new();
        let mut inventory = Inventory::default();
        let mut records = archive.entries()?.raw(true);
        while let Some((path, mut entry)) = next_record(&mut records)? {
            let kind = entry.header().entry_type();
            inventory.add(path.clone(), kind.is_dir())?;
            if kind.is_file() {
                entries.insert(path, saved_file(&mut entry)?);
            } else if !kind.is_dir() || entry.size() != 0 {
                return Err(invalid("unsupported full backup entry"));
            }
        }
        verify_tar_tail(archive.into_inner())?;
        Ok(Self { file, entries })
    }

    pub(super) fn write_delta(
        &self,
        current: &File,
        output: impl Write,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut source = File::open(directory_path(current))?;
        let reader = File::open(directory_path(current))?;
        let mut archive = Archive::new(DeadlineReader(reader, deadline));
        let mut delta = Builder::new(output);
        let mut inventory = Inventory::default();
        let mut records = archive.entries()?.raw(true);
        while let Some((path, mut entry)) = next_record(&mut records)? {
            let kind = entry.header().entry_type();
            let mode = entry.header().mode()?;
            let mtime = entry.header().mtime()?;
            inventory.add(path.clone(), kind.is_dir())?;
            if kind.is_dir() && entry.size() == 0 {
                append(&mut delta, &path, kind, mode, mtime, 0, io::empty())?;
            } else if kind.is_file() {
                let current = saved_file(&mut entry)?;
                if self
                    .entries
                    .get(&path)
                    .is_some_and(|base| current.size == base.size && current.digest == base.digest)
                {
                    append(
                        &mut delta,
                        &path,
                        EntryType::new(REFERENCE),
                        mode,
                        mtime,
                        current.digest.len() as u64,
                        &current.digest[..],
                    )?;
                } else {
                    source.seek(SeekFrom::Start(current.offset))?;
                    append(
                        &mut delta,
                        &path,
                        kind,
                        mode,
                        mtime,
                        current.size,
                        DeadlineReader(&mut source, deadline).take(current.size),
                    )?;
                }
            } else {
                return Err(invalid("unsupported current backup entry"));
            }
        }
        verify_tar_tail(archive.into_inner())?;
        delta.finish()
    }

    pub(super) fn resolve(
        &mut self,
        delta: impl Read,
        output: impl Write,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut delta = Archive::new(DeadlineReader(delta, deadline));
        let mut snapshot = Builder::new(output);
        let mut inventory = Inventory::default();
        let mut remaining = MAX_PAYLOAD;
        let mut records = delta.entries()?.raw(true);
        while let Some((path, mut entry)) = next_record(&mut records)? {
            check_deadline(deadline)?;
            let kind = entry.header().entry_type();
            let mode = entry.header().mode()?;
            let mtime = entry.header().mtime()?;
            inventory.add(path.clone(), kind.is_dir())?;
            if kind.as_byte() == REFERENCE {
                let mut digest = [0; 32];
                if entry.size() != digest.len() as u64 {
                    return Err(invalid("invalid incremental backup reference"));
                }
                entry.read_exact(&mut digest)?;
                let base = self
                    .entries
                    .get(&path)
                    .filter(|base| base.digest == digest)
                    .ok_or_else(|| {
                        invalid("incremental backup reference does not match its base")
                    })?;
                remaining = consume(remaining, base.size)?;
                self.file.seek(SeekFrom::Start(base.offset))?;
                append(
                    &mut snapshot,
                    &path,
                    EntryType::Regular,
                    mode,
                    mtime,
                    base.size,
                    DeadlineReader(&mut self.file, deadline).take(base.size),
                )?;
            } else if kind.is_file() || (kind.is_dir() && entry.size() == 0) {
                let size = entry.size();
                remaining = consume(remaining, size)?;
                append(&mut snapshot, &path, kind, mode, mtime, size, entry)?;
            } else {
                return Err(invalid("unsupported incremental backup entry"));
            }
        }
        verify_tar_tail(delta.into_inner())?;
        snapshot.finish()
    }
}

fn next_record<'a, R: Read>(
    entries: &mut tar::Entries<'a, R>,
) -> io::Result<Option<(PathBuf, tar::Entry<'a, R>)>> {
    let Some(mut entry) = entries.next().transpose()? else {
        return Ok(None);
    };
    let path = if entry.header().entry_type().is_gnu_longname() {
        // The account worker writes GNU tar. Bound long-name records before
        // allocating and leave other extension types to the allowlist.
        if entry.size() == 0 || entry.size() > MAX_GNU_NAME {
            return Err(invalid("invalid GNU tar path length"));
        }
        let mut name = vec![0; entry.size() as usize];
        entry.read_exact(&mut name)?;
        let name = name
            .strip_suffix(&[0])
            .filter(|name| !name.contains(&0))
            .ok_or_else(|| invalid("invalid GNU tar path"))?;
        entry = entries
            .next()
            .transpose()?
            .ok_or_else(|| invalid("missing entry after GNU tar path"))?;
        files::archive_path(Path::new(OsStr::from_bytes(name)))?
    } else {
        files::archive_path(&entry.path()?)?
    };
    Ok(Some((path, entry)))
}

fn saved_file<R: Read>(entry: &mut tar::Entry<'_, R>) -> io::Result<SavedFile> {
    let mut context = Context::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = entry.size();
    while remaining > 0 {
        let len = remaining.min(buf.len() as u64) as usize;
        entry.read_exact(&mut buf[..len])?;
        context.update(&buf[..len]);
        remaining -= len as u64;
    }
    let mut digest = [0; 32];
    digest.copy_from_slice(context.finish().as_ref());
    Ok(SavedFile {
        offset: entry.raw_file_position(),
        size: entry.size(),
        digest,
    })
}

fn append(
    archive: &mut Builder<impl Write>,
    path: &Path,
    kind: EntryType,
    mode: u32,
    mtime: u64,
    size: u64,
    mut contents: impl Read,
) -> io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(mode & 0o777);
    header.set_mtime(mtime);
    header.set_size(size);
    let mut contents = (&mut contents).take(size);
    archive.append_data(&mut header, path, &mut contents)?;
    if contents.limit() != 0 {
        return Err(invalid("incomplete backup entry"));
    }
    Ok(())
}

fn consume(remaining: u64, size: u64) -> io::Result<u64> {
    remaining
        .checked_sub(size)
        .ok_or_else(|| invalid("incremental snapshot exceeds the payload limit"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[test]
fn rejects_oversized_name_records_before_reading_the_body() {
    let mut input = tempfile::tempfile().unwrap();
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::GNULongName);
    header.set_size(MAX_GNU_NAME + 1);
    header.set_cksum();
    input.write_all(header.as_bytes()).unwrap();
    input.rewind().unwrap();
    let error = FullFiles::index(input, Instant::now() + std::time::Duration::from_secs(1))
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
