use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    io::{self, BufRead, BufReader},
    path::Path,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, RebuildAccount},
};
use tokio::time::Instant;

use super::{
    STATE_DIR, account_not_found, check_deadline, conflict, decode_account, fs_error, identity,
    login, open_local_db, owned_entry, ready_record, verify_owner,
};
use crate::{
    fs_root::{FsRoot, Owner},
    rebuild::run_plan_workers,
};

pub(crate) fn verify_rebuild_accounts(
    fs: &FsRoot,
    accounts: &[RebuildAccount],
    deadline: Instant,
) -> Result<Vec<Owner>, ResponseError> {
    if accounts.is_empty() {
        return Ok(Vec::new());
    }

    let mut users = HashSet::with_capacity(accounts.len());
    for account in accounts {
        check_deadline(deadline)?;
        validate::account_name(&account.user)?;
        if !users.insert(account.user.as_str()) {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "duplicate hosting account",
            ));
        }
    }

    // The planner holds the configuration lock throughout these reads.
    let passwd = index_local_db(fs, "/etc/passwd", &users, deadline)?;
    let shadow = index_local_db(fs, login::SHADOW, &users, deadline)?;
    let groups = index_local_db(fs, "/etc/group", &users, deadline)?;
    let records = fs
        .trusted_directory(Path::new(STATE_DIR))
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                account_not_found()
            } else {
                fs_error(error)
            }
        })?;
    let verified = run_plan_workers(accounts.len(), |index, workers| {
        let size = accounts.len().div_ceil(workers);
        let start = index * size;
        let accounts = &accounts[start..(start + size).min(accounts.len())];
        let mut batch = Vec::with_capacity(accounts.len());
        for account in accounts {
            check_deadline(deadline)?;
            let user = account.user.as_str();
            let name = format!("{user}.json");
            let record = FsRoot::open_trusted_file_at(&records, OsStr::new(&name), 0o7077);
            let (owner, suspended) = ready_record(decode_account(record)?)?;
            verify_owner(
                owned_entry(passwd.get(user).cloned(), &format!("/home/{user}"))?,
                owner,
            )?;
            login::parse_expiry(shadow.get(user).map(Vec::as_slice))?;
            identity::verify_group(groups.get(user).map(Vec::as_slice), owner)?;
            if suspended != account.suspended {
                return Err(conflict("hosting account suspension state does not match"));
            }
            batch.push(owner);
        }
        Ok(batch)
    })?;
    Ok(verified.into_iter().flatten().collect())
}

fn index_local_db<'a>(
    fs: &FsRoot,
    path: &str,
    users: &HashSet<&'a str>,
    deadline: Instant,
) -> Result<HashMap<&'a str, Vec<u8>>, ResponseError> {
    check_deadline(deadline)?;
    let mut reader = BufReader::new(open_local_db(fs, path).map_err(fs_error)?);
    let mut entries = HashMap::with_capacity(users.len());
    let mut line = Vec::new();
    loop {
        check_deadline(deadline)?;
        line.clear();
        if reader.read_until(b'\n', &mut line).map_err(fs_error)? == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let name = line.split(|&byte| byte == b':').next().unwrap_or_default();
        if let Ok(name) = std::str::from_utf8(name)
            && let Some(&user) = users.get(name)
            && entries.insert(user, line.clone()).is_some()
        {
            return Err(conflict(&format!(
                "duplicate local account entry in {path}"
            )));
        }
    }
    Ok(entries)
}
