use std::{
    collections::HashSet,
    io::{self, BufRead, BufReader},
    ops::RangeInclusive,
    path::Path,
};

use lpanel_proto::ResponseError;
use tokio::time::Instant;

use super::{
    STATE_DIR, State, check_deadline, conflict, database, fs_error, local_entry, login,
    numeric_field, open_local_db, read_account,
};
use crate::fs_root::{FsRoot, Owner};

const RESERVED_IDS: &str = "/var/lib/lpanel-agent/accounts/reserved-ids";

pub(super) fn allocate(fs: &FsRoot, deadline: Instant) -> Result<Owner, ResponseError> {
    let directory = Path::new(RESERVED_IDS);
    fs.private_directory(directory).map_err(fs_error)?;
    let mut uids = HashSet::new();
    let mut gids = HashSet::new();
    if super::account_portal_installed(fs) {
        uids.insert(super::ACCOUNT_PORTAL_WORKER_UID);
    }
    // Older records may predate ID reservations, including interrupted deletions.
    for name in fs.protected_names(Path::new(STATE_DIR)).map_err(fs_error)? {
        let path = Path::new(STATE_DIR).join(name);
        if path.extension().is_some_and(|ext| ext == "json")
            && let Some(account) = read_account(fs, &path)?
        {
            let owner = match account.state {
                State::Ready { owner, .. } | State::Deleting { owner, .. } => Some(owner),
                State::Creating => account.pending_owner,
            };
            if let Some(owner) = owner {
                uids.insert(owner.uid);
                gids.insert(owner.gid);
            }
        }
    }
    for db in ["/etc/passwd", "/etc/group"] {
        let file = open_local_db(fs, db).map_err(fs_error)?;
        for line in BufReader::new(file).split(b'\n') {
            let line = line.map_err(fs_error)?;
            let mut fields = line.split(|&byte| byte == b':').skip(2);
            if db == "/etc/passwd" {
                uids.extend(fields.next().and_then(numeric_field));
            }
            gids.extend(fields.next().and_then(numeric_field));
        }
    }
    let (uid_range, gid_range) = allocation_ranges(fs)?;
    require_local_subids(fs)?;
    let ids_unavailable = |path, kind| -> Result<_, ResponseError> {
        let mut unavailable = database::subordinate_ranges(fs, path).map_err(fs_error)?;
        unavailable.extend(reservations(fs, kind, true).map_err(fs_error)?);
        Ok(unavailable)
    };
    let subuids = ids_unavailable("/etc/subuid", "uid")?;
    let subgids = ids_unavailable("/etc/subgid", "gid")?;
    let uid = available_id(uid_range, &uids, subuids)
        .ok_or_else(|| conflict("no unused hosting UID in the configured range"))?;
    let preferred_gid = gid_range.contains(&uid)
        && !gids.contains(&uid)
        && !subgids.iter().any(|range| range.contains(&uid));
    let gid = if preferred_gid {
        uid
    } else {
        available_id(gid_range, &gids, subgids)
            .ok_or_else(|| conflict("no unused hosting GID in the configured range"))?
    };
    let owner = Owner { uid, gid };
    // Reserve before useradd so an interruption cannot make its ID reusable.
    reserve(fs, owner, deadline)?;
    Ok(owner)
}

fn available_id(
    bounds: RangeInclusive<u32>,
    used: &HashSet<u32>,
    mut delegated: Vec<RangeInclusive<u32>>,
) -> Option<u32> {
    delegated.sort_unstable_by_key(|range| *range.start());
    let mut delegated = delegated.into_iter().peekable();
    let mut id = *bounds.start();
    while bounds.contains(&id) {
        match delegated.peek() {
            Some(range) if *range.end() < id => {
                delegated.next();
                continue;
            }
            Some(range) if range.contains(&id) => {
                id = range.end().checked_add(1)?;
                continue;
            }
            _ => (),
        }
        if !matches!(id, 65535 | u32::MAX) && !used.contains(&id) {
            return Some(id);
        }
        id = id.checked_add(1)?;
    }
    None
}

pub(super) fn require_local_subids(fs: &FsRoot) -> Result<(), ResponseError> {
    let file = match open_local_db(fs, "/etc/nsswitch.conf") {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    for line in BufReader::new(file).lines() {
        let line = line.map_err(fs_error)?;
        let line = line.split('#').next().unwrap_or_default();
        if let Some((key, value)) = line.split_once(':')
            && key.trim() == "subid"
            && value.trim() != "files"
        {
            return Err(conflict(
                "hosting accounts require local subordinate ID delegation",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_subordinate_ids(fs: &FsRoot, owner: Owner) -> Result<(), ResponseError> {
    require_local_subids(fs)?;
    for (path, kind, id) in [
        ("/etc/subuid", "uid", owner.uid),
        ("/etc/subgid", "gid", owner.gid),
    ] {
        let current = database::subordinate_ranges(fs, path).map_err(fs_error)?;
        let retired = reservations(fs, kind, false).map_err(fs_error)?;
        if current
            .into_iter()
            .chain(retired)
            .any(|range| range.contains(&id))
        {
            return Err(conflict(
                "reserved hosting identity overlaps a subordinate ID grant",
            ));
        }
    }
    Ok(())
}

fn reservations(
    fs: &FsRoot,
    kind: &str,
    include_primary: bool,
) -> io::Result<Vec<RangeInclusive<u32>>> {
    let names = match fs.protected_names(Path::new(RESERVED_IDS)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let prefix = format!("{kind}-");
    names
        .iter()
        .filter_map(|name| {
            let fields = name.as_encoded_bytes().strip_prefix(prefix.as_bytes())?;
            let mut fields = fields.splitn(2, |&byte| byte == b'-');
            let invalid = || io::Error::other("invalid hosting ID reservation");
            let start = fields.next().and_then(numeric_field);
            let end = match fields.next() {
                Some(end) => numeric_field(end),
                None if include_primary => start,
                None => return None,
            };
            Some(match (start, end) {
                (Some(start), Some(end)) if start <= end => Ok(start..=end),
                _ => Err(invalid()),
            })
        })
        .collect()
}

pub(super) fn reserve_subordinate(
    fs: &FsRoot,
    path: &str,
    ranges: impl IntoIterator<Item = io::Result<RangeInclusive<u32>>>,
    deadline: Instant,
) -> io::Result<()> {
    let kind = if path == "/etc/subuid" { "uid" } else { "gid" };
    let directory = Path::new(RESERVED_IDS);
    for range in ranges {
        let range = range?;
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "subordinate ID reservation deadline expired",
            ));
        }
        // Store whole ranges so even a large delegation needs just one entry.
        let name = format!("{kind}-{}-{}", range.start(), range.end());
        fs.private_directory(directory)?;
        fs.write_atomic(directory.join(name), b"", 0o600, super::agent_owner())?;
    }
    Ok(())
}

fn allocation_ranges(
    fs: &FsRoot,
) -> Result<(RangeInclusive<u32>, RangeInclusive<u32>), ResponseError> {
    let mut bounds = [1000, 60_000, 1000, 60_000];
    let file = match open_local_db(fs, "/etc/login.defs") {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((1000..=60_000, 1000..=60_000));
        }
        Err(error) => return Err(fs_error(error)),
    };
    for line in BufReader::new(file).lines() {
        let line = line.map_err(fs_error)?;
        let mut fields = line.split_whitespace();
        let bound = match fields.next() {
            Some("UID_MIN") => &mut bounds[0],
            Some("UID_MAX") => &mut bounds[1],
            Some("GID_MIN") => &mut bounds[2],
            Some("GID_MAX") => &mut bounds[3],
            _ => continue,
        };
        *bound = fields
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| conflict("invalid UID or GID range in /etc/login.defs"))?;
    }
    let [uid_min, uid_max, gid_min, gid_max] = bounds;
    Ok((uid_min.max(1000)..=uid_max, gid_min.max(1000)..=gid_max))
}

pub(super) fn reserve(fs: &FsRoot, owner: Owner, deadline: Instant) -> Result<(), ResponseError> {
    let directory = Path::new(RESERVED_IDS);
    check_deadline(deadline)?;
    fs.private_directory(directory).map_err(fs_error)?;
    for (kind, id) in [("uid", owner.uid), ("gid", owner.gid)] {
        check_deadline(deadline)?;
        fs.write_atomic(
            directory.join(format!("{kind}-{id}")),
            b"",
            0o600,
            super::agent_owner(),
        )
        .map_err(fs_error)?;
    }
    Ok(())
}

pub(super) fn verify(fs: &FsRoot, user: &str, owner: Owner) -> Result<(), ResponseError> {
    login::read_expiry(fs, user)?;
    verify_group(local_entry(fs, "/etc/group", user)?.as_deref(), owner)
}

pub(super) fn verify_group(entry: Option<&[u8]>, owner: Owner) -> Result<(), ResponseError> {
    let entry = entry.ok_or_else(|| conflict("managed account is missing its private group"))?;
    let fields: Vec<_> = entry.split(|&byte| byte == b':').collect();
    if !matches!(fields.as_slice(), [_, _, gid, _] if numeric_field(gid) == Some(owner.gid)) {
        return Err(conflict(
            "managed account private group does not match its primary GID",
        ));
    }
    Ok(())
}

pub(super) fn any_records(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    for path in database::PATHS {
        if database::open(fs, path).map_err(fs_error)?.is_some()
            && local_entry(fs, path, user)?.is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

// Used only for a persisted Creating record with a reserved identity.
pub(super) async fn remove_partial(
    fs: &FsRoot,
    user: &str,
    owner: Owner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = fs.clone();
    let user = user.to_owned();
    tokio::task::spawn_blocking(move || {
        check_deadline(deadline)?;
        require_local_subids(&fs)?;
        {
            let locks = database::Locks::acquire(&fs).map_err(fs_error)?;
            database::verify_removable(&fs, &user, owner).map_err(fs_error)?;
            database::reserve_current_subordinate(&fs, &user, owner, &locks, deadline)
                .map_err(fs_error)?;
            database::remove_records(&fs, &user, owner, &locks, deadline).map_err(fs_error)?;
        }
        database::check_removal(&fs, &user, Some(owner.uid))
    })
    .await
    .map_err(|error| fs_error(io::Error::other(error)))?
}

pub(super) fn verify_partial_owner(
    fs: &FsRoot,
    user: &str,
    owner: Owner,
) -> Result<(), ResponseError> {
    if let Some(group) = local_entry(fs, "/etc/group", user)?
        && group
            .split(|&byte| byte == b':')
            .nth(2)
            .and_then(super::numeric_field)
            != Some(owner.gid)
    {
        return Err(conflict(
            "partial account group does not match its reserved GID",
        ));
    }
    let passwd = open_local_db(fs, "/etc/passwd").map_err(fs_error)?;
    for line in BufReader::new(passwd).split(b'\n') {
        let line = line.map_err(fs_error)?;
        let fields: Vec<_> = line.split(|&byte| byte == b':').collect();
        if fields.first().copied() != Some(user.as_bytes())
            && (fields.get(2).and_then(|field| numeric_field(field)) == Some(owner.uid)
                || fields.get(3).and_then(|field| numeric_field(field)) == Some(owner.gid))
        {
            return Err(conflict(
                "reserved account identity is used by another login",
            ));
        }
    }
    let groups = open_local_db(fs, "/etc/group").map_err(fs_error)?;
    for line in BufReader::new(groups).split(b'\n') {
        let line = line.map_err(fs_error)?;
        let mut fields = line.split(|&byte| byte == b':');
        if fields.next() != Some(user.as_bytes())
            && fields.nth(1).and_then(numeric_field) == Some(owner.gid)
        {
            return Err(conflict("reserved GID is used by another group"));
        }
    }
    Ok(())
}
