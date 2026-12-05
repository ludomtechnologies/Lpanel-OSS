use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};

use maxminddb::{Reader, path};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::{
    STORE, agent_owner, geoip,
    stats::{Month, Record, months_before},
    traffic_log_path,
};
use crate::fs_root::FsRoot;

const ROTATIONS: u8 = 7;
const READ_BUDGET: u64 = 64 * 1024 * 1024;
const MAX_RECORD: u64 = 64 * 1024;
const MAX_STATE: u64 = 8 * 1024 * 1024;
const CHECKPOINT: u64 = 64;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub collected_at: i64,
    #[serde(default)]
    processed_through: Option<i64>,
    complete_day: Option<i64>,
    cursors: Vec<Cursor>,
    pub months: BTreeMap<String, Month>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    dev: u64,
    ino: u64,
    offset: u64,
    checkpoint: [u8; 32],
    discarding: bool,
}

impl State {
    pub(super) fn processed_through(&self) -> Option<i64> {
        // Older states already distinguish complete sweeps from partial batches.
        self.processed_through
            .or_else(|| self.complete_day.map(|_| self.collected_at))
    }

    pub(super) fn load(fs: &FsRoot, id: &str) -> io::Result<Option<Self>> {
        let dir = match fs.trusted_directory(Path::new(STORE)) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        Self::read(&dir, id)
    }

    fn read(directory: &File, id: &str) -> io::Result<Option<Self>> {
        let name = format!("{id}.json");
        let mut file = match FsRoot::open_trusted_file_at(directory, OsStr::new(&name), 0o077) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.by_ref().take(MAX_STATE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STATE {
            return Err(io::Error::other("traffic statistics exceed the size limit"));
        }
        let state: Self = serde_json::from_slice(&bytes)?;
        if !state.months.values().all(Month::valid) {
            return Err(io::Error::other("invalid unique visitor data"));
        }
        Ok(Some(state))
    }

    fn save(&self, fs: &FsRoot, id: &str) -> io::Result<()> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() as u64 > MAX_STATE {
            return Err(io::Error::other("traffic statistics exceed the size limit"));
        }
        fs.write_atomic(
            Path::new(STORE).join(format!("{id}.json")),
            &bytes,
            0o600,
            agent_owner(),
        )
    }
}

pub(super) fn collect_site(
    fs: &FsRoot,
    directory: &File,
    id: &str,
    domain: &str,
    clock: impl FnOnce() -> OffsetDateTime,
    geo: &mut Option<Option<Reader<Vec<u8>>>>,
) -> io::Result<bool> {
    collect_site_with_budget(fs, directory, id, domain, clock, geo, READ_BUDGET)
}

pub(super) fn collect_site_with_budget(
    fs: &FsRoot,
    directory: &File,
    id: &str,
    domain: &str,
    clock: impl FnOnce() -> OffsetDateTime,
    geo: &mut Option<Option<Reader<Vec<u8>>>>,
    mut budget: u64,
) -> io::Result<bool> {
    let mut state = State::read(directory, id)?.unwrap_or_default();
    let logs = open_logs(fs, domain, id)?;
    // Each file's length is already fixed. Entries written between the start
    // of the sweep and a log snapshot must be eligible for this batch.
    let now = clock();
    let day = now.unix_timestamp().div_euclid(86400);
    if state.complete_day == Some(day) {
        return Ok(true);
    }
    let processed_through = state.processed_through();
    let geo = geo.get_or_insert_with(|| geoip(fs)).as_ref();
    let key = hmac::Key::new(hmac::HMAC_SHA256, id.as_bytes());
    let earliest_month = months_before(now, 12);
    let prefix = format!("{id} ");
    let mut cursors = Vec::new();
    let mut complete = true;
    for (file, len, mut cursor) in logs {
        if cursors
            .iter()
            .any(|existing: &Cursor| (existing.dev, existing.ino) == (cursor.dev, cursor.ino))
        {
            continue;
        }
        if let Some(old) = state
            .cursors
            .iter()
            .find(|old| (old.dev, old.ino) == (cursor.dev, cursor.ino))
            && old.offset <= len
            && old.checkpoint == checkpoint(&file, old.offset)?
        {
            cursor.offset = old.offset;
            cursor.checkpoint = old.checkpoint;
            cursor.discarding = old.discarding;
        }
        if cursor.offset < len {
            let offset = cursor.offset;
            let scanned = scan(&file, offset, len, budget, cursor.discarding, |line| {
                let Some(json) = line.strip_prefix(prefix.as_bytes()) else {
                    return;
                };
                let text = String::from_utf8_lossy(json);
                let Ok(record) = serde_json::from_str::<Record<'_>>(&text) else {
                    return;
                };
                record.add(
                    &mut state.months,
                    &key,
                    &earliest_month,
                    now,
                    |ip| {
                        let result = geo?.lookup(ip).ok()?;
                        result
                            .decode_path::<String>(&path!["country", "iso_code"])
                            .ok()
                            .flatten()
                    },
                    geo.is_some(),
                );
            })?;
            cursor.offset = scanned.offset;
            cursor.discarding = scanned.discarding;
            if cursor.offset != offset {
                cursor.checkpoint = checkpoint(&file, cursor.offset)?;
            }
            budget = budget.saturating_sub(cursor.offset - offset);
            complete &= scanned.eof;
        }
        cursors.push(cursor);
    }
    // Rotation can rename the current log after we've opened the numbered
    // files but before we open the current one. Retain recently missing
    // identities so their already-counted bytes don't reappear as new traffic.
    let missing = state
        .cursors
        .into_iter()
        .filter(|old| {
            !cursors
                .iter()
                .any(|current| (old.dev, old.ino) == (current.dev, current.ino))
        })
        .take(usize::from(ROTATIONS) + 1)
        .collect::<Vec<_>>();
    cursors.extend(missing);
    state.cursors = cursors;
    state.months.retain(|month, _| month >= &earliest_month);
    // Keep the newest sessions actually seen in the logs so a bounded
    // catch-up batch can resume an older month's visits after downtime.
    for (_, month) in state.months.iter_mut().rev().skip(2) {
        month.discard_sessions();
    }
    // Aggregate and checkpoint commit together. A failed write can be retried
    // without double-counting a successfully published batch.
    state.processed_through = if complete {
        Some(now.unix_timestamp())
    } else {
        processed_through
    };
    state.collected_at = now.unix_timestamp();
    state.complete_day = complete.then_some(day);
    state.save(fs, id)?;
    Ok(complete)
}

fn open_logs(fs: &FsRoot, domain: &str, id: &str) -> io::Result<Vec<(File, u64, Cursor)>> {
    let path = traffic_log_path(domain, id);
    let path = Path::new(&path);
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing hosted log directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing hosted log name"))?;
    let directory = match fs.trusted_directory(parent) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut files = Vec::new();
    for rotation in (0..=ROTATIONS).rev() {
        let mut rotated = OsString::from(name);
        if rotation != 0 {
            rotated.push(format!(".{rotation}"));
        }
        match FsRoot::open_private_log_at(&directory, &rotated) {
            Ok(file) => {
                let meta = file.metadata()?;
                let checkpoint = checkpoint(&file, 0)?;
                files.push((
                    file,
                    meta.len(),
                    Cursor {
                        dev: meta.dev(),
                        ino: meta.ino(),
                        checkpoint,
                        ..Cursor::default()
                    },
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(files)
}

fn checkpoint(file: &File, offset: u64) -> io::Result<[u8; 32]> {
    let mut bytes = [0; CHECKPOINT as usize];
    let len = offset.min(CHECKPOINT);
    file.read_exact_at(&mut bytes[..len as usize], offset - len)?;
    let mut sum = [0; 32];
    sum.copy_from_slice(digest::digest(&digest::SHA256, &bytes[..len as usize]).as_ref());
    Ok(sum)
}

struct Scan {
    offset: u64,
    eof: bool,
    discarding: bool,
}

fn scan(
    mut file: &File,
    mut offset: u64,
    len: u64,
    budget: u64,
    mut discarding: bool,
    mut record: impl FnMut(&[u8]),
) -> io::Result<Scan> {
    let limit = offset.saturating_add(budget).min(len);
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new(file.take(len - offset));
    let mut line = Vec::new();
    while offset < limit {
        if discarding {
            let chunk = reader.fill_buf()?;
            let count = chunk.len().min((limit - offset) as usize);
            if count == 0 {
                break;
            }
            let consumed = if let Some(end) = chunk[..count].iter().position(|&byte| byte == b'\n')
            {
                discarding = false;
                end + 1
            } else {
                count
            };
            reader.consume(consumed);
            offset += consumed as u64;
            continue;
        }
        line.clear();
        let size = (&mut reader)
            .take(MAX_RECORD + 1)
            .read_until(b'\n', &mut line)? as u64;
        if line.last() == Some(&b'\n') {
            offset += size;
            if size <= MAX_RECORD {
                record(&line[..line.len() - 1]);
            }
        } else if size > MAX_RECORD {
            offset += size;
            discarding = true;
        } else {
            // A concurrent writer may complete this line after the snapshot.
            return Ok(Scan {
                offset,
                eof: true,
                discarding: false,
            });
        }
    }
    Ok(Scan {
        offset,
        eof: offset >= len,
        discarding,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn checkpoints_an_oversized_record_and_resumes_at_its_newline() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![b'x'; MAX_RECORD as usize * 3])
            .unwrap();
        file.write_all(b"continuation\nnext record\nincomplete")
            .unwrap();
        let len = file.metadata().unwrap().len();
        let first = scan(&file, 0, len, MAX_RECORD, false, |_| {
            panic!("oversized entry was parsed")
        })
        .unwrap();
        assert!(first.discarding);
        assert!(!first.eof);
        let mut records = Vec::new();
        let second = scan(&file, first.offset, len, len, first.discarding, |line| {
            records.push(line.to_vec())
        })
        .unwrap();
        assert_eq!(records, [b"next record".to_vec()]);
        assert_eq!(second.offset, len - b"incomplete".len() as u64);
        assert!(!second.discarding);
    }
}
