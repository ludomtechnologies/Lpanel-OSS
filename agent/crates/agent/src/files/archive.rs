use std::{
    ffi::OsStr,
    fs::{File, Permissions},
    io::{self, Cursor, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use lpanel_proto::validate::files::{self, ArchiveFormat, PATH_LIMIT, TRANSFER_LIMIT};
use rustix::fs::Dir;
use tar::{Archive, Builder, EntryType, Header};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use super::tree::{
    Budget, MAX_ENTRIES, MAX_EXPANDED, create_file, create_public_directory, directory, inspect,
    invalid, limited_copy, open_regular,
};

const MAX_TAR_STREAM: u64 = MAX_EXPANDED + 8 * 1024 * 1024;

pub(super) fn extract(mut file: File, to: &File, format: ArchiveFormat) -> io::Result<()> {
    // Snapshot a bounded input so a concurrently growing archive cannot extend
    // the parser's input or change its view of the central directory.
    let mut bytes = Vec::new();
    limited_copy(&mut file, &mut bytes, TRANSFER_LIMIT as u64)?;
    let mut output = Extractor {
        root: to,
        budget: Budget::default(),
    };
    match format {
        ArchiveFormat::Zip => {
            let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(invalid_archive)?;
            if zip.len() > MAX_ENTRIES {
                return Err(invalid("archive has too many entries"));
            }
            for i in 0..zip.len() {
                let mut entry = zip.by_index(i).map_err(invalid_archive)?;
                let kind = entry.unix_mode().unwrap_or_default() & 0o170000;
                let is_dir = entry.is_dir();
                if kind != 0 && kind != if is_dir { 0o040000 } else { 0o100000 } {
                    return Err(invalid("archive contains a link or special file"));
                }
                let size = entry.size();
                let path = archive_path(entry.name_raw(), is_dir)?;
                output.entry(&path, is_dir, size, &mut entry)?;
            }
        }
        ArchiveFormat::TarGz => {
            let decoder = MultiGzDecoder::new(&bytes[..]);
            let mut archive = Archive::new(BoundedReader {
                reader: decoder,
                remaining: MAX_TAR_STREAM,
            });
            let mut entries = 0;
            let mut long_name = None;
            for entry in archive.entries().map_err(invalid_archive)?.raw(true) {
                let mut entry = entry.map_err(invalid_archive)?;
                let kind = entry.header().entry_type();
                if kind.is_gnu_longname() {
                    if long_name.is_some() || entry.size() > (PATH_LIMIT + 1) as u64 {
                        return Err(invalid("invalid GNU tar long name"));
                    }
                    let mut bytes = Vec::new();
                    entry.read_to_end(&mut bytes).map_err(invalid_archive)?;
                    if bytes.pop() != Some(0) {
                        return Err(invalid("invalid GNU tar long name"));
                    }
                    long_name = Some(bytes);
                    continue;
                }
                entries += 1;
                if entries > MAX_ENTRIES {
                    return Err(invalid("archive has too many entries"));
                }
                if !kind.is_file() && !kind.is_dir() {
                    return Err(invalid(
                        "archive contains a link, special file or extended header",
                    ));
                }
                let size = entry.size();
                let path = match long_name.take() {
                    Some(name) => archive_path(&name, kind.is_dir())?,
                    None => archive_path(&entry.path_bytes(), kind.is_dir())?,
                };
                output.entry(&path, kind.is_dir(), size, &mut entry)?;
            }
            if long_name.is_some() {
                return Err(invalid("GNU tar long name has no entry"));
            }
            // Validate the gzip footer and bound padding after the tar end marker.
            let mut tail = archive.into_inner();
            let mut buffer = [0; 8192];
            loop {
                let length = tail.read(&mut buffer).map_err(invalid_archive)?;
                if length == 0 {
                    break;
                }
                if buffer[..length].iter().any(|&byte| byte != 0) {
                    return Err(invalid("unexpected data after the tar archive"));
                }
            }
        }
    }
    Ok(())
}

fn invalid_archive(_: impl std::fmt::Display) -> io::Error {
    invalid("invalid or unsupported archive")
}

fn archive_path(raw: &[u8], is_dir: bool) -> io::Result<String> {
    let name = std::str::from_utf8(raw).map_err(|_| invalid("archive names must be UTF-8"))?;
    let name = if is_dir {
        name.strip_suffix('/').unwrap_or(name)
    } else {
        name
    };
    if is_dir && name == "." {
        return Ok(String::new());
    }
    let name = name.strip_prefix("./").unwrap_or(name);
    files::relative_path(name).map_err(|_| invalid("unsafe archive entry path"))?;
    Ok(name.to_owned())
}

struct Extractor<'a> {
    root: &'a File,
    budget: Budget,
}

impl Extractor<'_> {
    fn entry(
        &mut self,
        path: &str,
        is_dir: bool,
        size: u64,
        input: &mut impl Read,
    ) -> io::Result<()> {
        if size > self.budget.remaining() || (is_dir && size != 0) {
            return Err(invalid(
                "archive exceeds its expanded size limit or a directory contains data",
            ));
        }
        if path.is_empty() {
            return Ok(());
        }
        let mut parts = path.split('/').peekable();
        let mut dir = self.root.try_clone()?;
        let mut depth = 0;
        while let Some(part) = parts.next() {
            depth += 1;
            if parts.peek().is_some() || is_dir {
                let name = OsStr::new(part);
                dir = match create_public_directory(&dir, name) {
                    Ok(child) => {
                        self.budget.entry(depth)?;
                        child
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        directory(&dir, name)?
                    }
                    Err(error) => return Err(error),
                };
            } else {
                self.budget.entry(depth)?;
                let mut file = create_file(&dir, OsStr::new(part))?;
                if self.budget.write(input, &mut file)? != size {
                    return Err(invalid("archive entry size does not match its contents"));
                }
                file.set_permissions(Permissions::from_mode(0o644))?;
                file.sync_all()?;
            }
        }
        Ok(())
    }
}

struct BoundedReader<R> {
    reader: R,
    remaining: u64,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(self.remaining.saturating_add(1) as usize);
        let read = self.reader.read(&mut buffer[..length])?;
        self.remaining = self
            .remaining
            .checked_sub(read as u64)
            .ok_or_else(|| invalid("archive stream exceeds its expanded byte limit"))?;
        Ok(read)
    }
}

struct BoundedWriter<W> {
    writer: W,
    remaining: usize,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() > self.remaining {
            return Err(invalid("compressed archive exceeds 16 MiB"));
        }
        let written = self.writer.write(buffer)?;
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

pub(super) fn compress(
    source: &File,
    name: &OsStr,
    file: File,
    format: ArchiveFormat,
) -> io::Result<()> {
    let output = BoundedWriter {
        writer: file,
        remaining: TRANSFER_LIMIT,
    };
    let name_str = name
        .to_str()
        .ok_or_else(|| invalid("archive names must be UTF-8"))?;
    let file = match format {
        ArchiveFormat::Zip => {
            let mut writer = ZipWriter::new_stream(output);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            compress_tree(
                source,
                name,
                name_str,
                1,
                &mut Budget::default(),
                &mut |path, input, budget| {
                    match input {
                        Some((file, _)) => {
                            writer.start_file(path, options).map_err(invalid_archive)?;
                            budget.write(file, &mut writer)?;
                        }
                        None => writer
                            .add_directory(format!("{path}/"), options)
                            .map_err(invalid_archive)?,
                    }
                    Ok(())
                },
            )?;
            writer
                .finish()
                .map_err(invalid_archive)?
                .into_inner()
                .writer
        }
        ArchiveFormat::TarGz => {
            let mut writer = Builder::new(GzEncoder::new(output, Compression::fast()));
            compress_tree(
                source,
                name,
                name_str,
                1,
                &mut Budget::default(),
                &mut |path, input, budget| {
                    let mut header = Header::new_ustar();
                    match input {
                        Some((file, size)) => {
                            if size > budget.remaining() {
                                return Err(invalid("tree exceeds the expanded byte limit"));
                            }
                            header.set_entry_type(EntryType::Regular);
                            header.set_mode(0o600);
                            header.set_size(size);
                            let mut count = BoundedReader {
                                reader: file,
                                remaining: size,
                            };
                            writer.append_data(&mut header, Path::new(path), &mut count)?;
                            if count.remaining != 0 {
                                return Err(invalid("file changed while compressing"));
                            }
                            budget.account_bytes(size);
                        }
                        None => {
                            header.set_entry_type(EntryType::Directory);
                            header.set_mode(0o700);
                            header.set_size(0);
                            writer.append_data(&mut header, Path::new(path), io::empty())?;
                        }
                    }
                    Ok(())
                },
            )?;
            writer.into_inner()?.finish()?.writer
        }
    };
    file.sync_all()
}

type AddEntry<'a> = dyn FnMut(&str, Option<(&mut File, u64)>, &mut Budget) -> io::Result<()> + 'a;

fn compress_tree(
    parent: &File,
    name: &OsStr,
    path: &str,
    depth: usize,
    budget: &mut Budget,
    add: &mut AddEntry<'_>,
) -> io::Result<()> {
    budget.entry(depth)?;
    files::relative_path(path).map_err(|_| invalid("unsafe archive entry path"))?;
    if inspect(parent, name)?.is_dir() {
        let child = directory(parent, name)?;
        add(path, None, budget)?;
        for entry in Dir::read_from(&child)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .to_str()
                .map_err(|_| invalid("archive names must be UTF-8"))?;
            if !matches!(name, "." | "..") {
                compress_tree(
                    &child,
                    OsStr::new(name),
                    &format!("{path}/{name}"),
                    depth + 1,
                    budget,
                    add,
                )?;
            }
        }
    } else {
        let (mut file, metadata) = open_regular(parent, name)?;
        add(path, Some((&mut file, metadata.len())), budget)?;
    }
    Ok(())
}
