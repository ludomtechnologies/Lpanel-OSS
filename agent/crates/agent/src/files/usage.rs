use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use rustix::fs::Dir;
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use super::{Work, WorkerRequest, encode_work, internal, io_error, open_home, run, tree};
use crate::{account, operations::Operations};

const CACHE_TTL: Duration = Duration::from_secs(60);
const CACHE_SIZE: usize = 64;
const WORKER_TIMEOUT: Duration = Duration::from_secs(5);
const SCAN_TIME: Duration = Duration::from_secs(2);
const ENTRY_LIMIT: usize = 100_000;
const DIRECTORY_LIMIT: usize = 1024;
const DEPTH_LIMIT: usize = 64;
static SCAN_WORKERS: Semaphore = Semaphore::const_new(2);

// Account UIDs/GIDs are never reassigned by Lpanel. Include the pinned home
// identity so a replacement home also starts with an empty cache.
type Home = (u32, u32, u64, u64);

#[derive(Default)]
pub(crate) struct Cache(Mutex<HashMap<Home, (Instant, Value)>>);

impl Cache {
    fn get(&self, home: Home) -> Result<Option<Value>, ResponseError> {
        let entries = self.0.lock().map_err(|_| internal("disk usage cache"))?;
        Ok(entries
            .get(&home)
            .filter(|(time, _)| time.elapsed() < CACHE_TTL)
            .map(|(_, value)| value.clone()))
    }

    fn insert(&self, home: Home, value: &Value) -> Result<(), ResponseError> {
        let mut entries = self.0.lock().map_err(|_| internal("disk usage cache"))?;
        entries.retain(|_, (time, _)| time.elapsed() < CACHE_TTL);
        if entries.len() >= CACHE_SIZE
            && let Some(oldest) = entries.iter().min_by_key(|(_, (time, _))| time)
        {
            let home = *oldest.0;
            entries.remove(&home);
        }
        entries.insert(home, (Instant::now(), value.clone()));
        Ok(())
    }
}

pub(crate) async fn measure(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: tokio::time::Instant,
) -> Result<Value, ResponseError> {
    let user = validate::account_state_params(params, &ops.fs.system_path("/etc/passwd"))?;
    let deadline = deadline.min(tokio::time::Instant::now() + WORKER_TIMEOUT);
    let _account = ops.lock_account_database(user, deadline).await?;
    let (owner, _) = account::ready_account(&ops.fs, user)?;
    let home = open_home(ops, user, owner)
        .map_err(io_error)?
        .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "account home does not exist"))?;
    let metadata = home.metadata().map_err(io_error)?;
    let key = (owner.uid, owner.gid, metadata.dev(), metadata.ino());
    if let Some(result) = ops.disk_usage.get(key)? {
        return Ok(result);
    }
    let _worker = SCAN_WORKERS.try_acquire().map_err(|_| {
        ResponseError::new(ErrorCode::Conflict, "disk usage scans are busy; try again")
    })?;
    let result = run(
        ops,
        &home,
        owner,
        encode_work(&WorkerRequest {
            webdav: None,
            work: Work::Usage,
        })?,
        deadline,
    )
    .await?;
    let value = json!({
        "scan": result.value,
        "measured_at": SystemTime::now().duration_since(UNIX_EPOCH).map_err(internal)?.as_secs(),
    });
    ops.disk_usage.insert(key, &value)?;
    Ok(value)
}

#[derive(Default, Serialize)]
#[serde(deny_unknown_fields)]
struct Usage {
    bytes: u64,
    inodes: u64,
}

impl Usage {
    fn add(&mut self, other: &Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.inodes = self.inodes.saturating_add(other.inodes);
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    parent: Option<usize>,
    name: String,
    usage: Usage,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scan {
    total: Usage,
    directories: Vec<Directory>,
    complete: bool,
    directories_truncated: bool,
}

struct Walk {
    remaining: usize,
    deadline: Instant,
    complete: bool,
    directories_truncated: bool,
    directories: Vec<Directory>,
    links: HashSet<(u64, u64)>,
}

pub(super) fn scan(home: &File) -> io::Result<Scan> {
    scan_with_budget(home, ENTRY_LIMIT, Instant::now() + SCAN_TIME)
}

fn scan_with_budget(home: &File, remaining: usize, deadline: Instant) -> io::Result<Scan> {
    let root = tree::directory(home, OsStr::new("."))?;
    let mut walk = Walk {
        remaining,
        deadline,
        complete: true,
        directories_truncated: false,
        directories: Vec::new(),
        links: HashSet::new(),
    };
    let metadata = root.metadata()?;
    let total = walk.directory(&root, &metadata, None, 0);
    Ok(Scan {
        total,
        directories: walk.directories,
        complete: walk.complete,
        directories_truncated: walk.directories_truncated,
    })
}

impl Walk {
    fn usage(&mut self, metadata: &Metadata) -> Usage {
        // Directory link counts reflect children, not duplicate directory entries.
        if !metadata.is_dir()
            && metadata.nlink() > 1
            && !self.links.insert((metadata.dev(), metadata.ino()))
        {
            return Usage::default();
        }
        Usage {
            bytes: metadata.blocks().saturating_mul(512),
            inodes: 1,
        }
    }

    fn directory(
        &mut self,
        directory: &File,
        metadata: &Metadata,
        parent: Option<usize>,
        depth: usize,
    ) -> Usage {
        let mut total = self.usage(metadata);
        if depth >= DEPTH_LIMIT || Instant::now() >= self.deadline {
            self.complete = false;
            return total;
        }
        let Ok(entries) = Dir::read_from(directory) else {
            self.complete = false;
            return total;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.complete = false;
                break;
            };
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if self.remaining == 0 || Instant::now() >= self.deadline {
                self.complete = false;
                break;
            }
            self.remaining -= 1;
            let name = OsStr::from_bytes(name);
            let usage = match tree::inspect(directory, name) {
                Ok(metadata) if metadata.is_dir() => {
                    self.child(directory, name, &metadata, parent, depth)
                }
                Ok(metadata) => self.usage(&metadata),
                Err(_) => {
                    self.complete = false;
                    continue;
                }
            };
            total.add(&usage);
        }
        total
    }

    fn child(
        &mut self,
        directory: &File,
        name: &OsStr,
        metadata: &Metadata,
        parent: Option<usize>,
        depth: usize,
    ) -> Usage {
        let row = if self.directories.len() < DIRECTORY_LIMIT {
            let index = self.directories.len();
            self.directories.push(Directory {
                parent,
                name: name.to_string_lossy().into_owned(),
                usage: Usage::default(),
            });
            Some(index)
        } else {
            self.directories_truncated = true;
            None
        };
        let usage = match tree::directory(directory, name).and_then(|child| {
            let opened = child.metadata()?;
            if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(io::Error::other("directory changed during scan"));
            }
            Ok(self.directory(&child, &opened, row, depth + 1))
        }) {
            Ok(usage) => usage,
            Err(_) => {
                self.complete = false;
                self.usage(metadata)
            }
        };
        if let Some(row) = row {
            self.directories[row].usage.add(&usage);
        }
        usage
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn scan_obeys_entry_and_time_budgets_and_counts_links_once() {
        let temp = tempfile::tempdir().unwrap();
        let root = File::open(temp.path()).unwrap();
        let deadline = || Instant::now() + SCAN_TIME;
        let folder = temp.path().join("web");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("page"), b"some contents").unwrap();
        fs::hard_link(folder.join("page"), folder.join("duplicate")).unwrap();

        let result = scan_with_budget(&root, 3, deadline()).unwrap();
        assert!(result.complete);
        assert_eq!(result.total.inodes, 3);
        assert_eq!(result.directories[0].usage.inodes, 2);
        assert_eq!(
            result.total.bytes,
            512 * [temp.path(), &folder, &folder.join("page")]
                .iter()
                .map(|path| fs::metadata(path).unwrap().blocks())
                .sum::<u64>()
        );

        let partial = scan_with_budget(&root, 1, deadline()).unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.total.inodes, 2);
        let expired = scan_with_budget(&root, ENTRY_LIMIT, Instant::now()).unwrap();
        assert!(!expired.complete);
        assert_eq!(expired.total.inodes, 1);
    }

    #[test]
    fn display_limit_does_not_truncate_the_account_total() {
        let temp = tempfile::tempdir().unwrap();
        for n in 0..=DIRECTORY_LIMIT {
            fs::create_dir(temp.path().join(n.to_string())).unwrap();
        }
        let root = File::open(temp.path()).unwrap();
        let result = scan_with_budget(&root, ENTRY_LIMIT, Instant::now() + SCAN_TIME).unwrap();
        assert!(result.complete);
        assert!(result.directories_truncated);
        assert_eq!(result.directories.len(), DIRECTORY_LIMIT);
        assert_eq!(result.total.inodes, DIRECTORY_LIMIT as u64 + 2);
    }
}
