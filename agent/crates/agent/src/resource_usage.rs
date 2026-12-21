use std::{
    collections::HashSet,
    ffi::OsStr,
    fs::File,
    io::Read,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    account, account_slice, appinstall, cron,
    fs_root::FsRoot,
    hosted_runtime,
    operations::{Operations, timed_out},
};

const MAX_STAT_BYTES: u64 = 64 * 1024;
const MAX_REPORTS: usize = 4;

#[derive(Default)]
pub(crate) struct ReportAdmission(Mutex<HashSet<i64>>);

impl ReportAdmission {
    fn try_acquire(self: &Arc<Self>, client_id: i64) -> Result<ReportPermit, ResponseError> {
        let busy = || ResponseError::new(ErrorCode::Conflict, "resource usage reports are busy");
        let mut clients = self.0.lock().map_err(|_| busy())?;
        if clients.len() >= MAX_REPORTS || !clients.insert(client_id) {
            return Err(busy());
        }
        Ok(ReportPermit {
            admission: self.clone(),
            client_id,
        })
    }
}

struct ReportPermit {
    admission: Arc<ReportAdmission>,
    client_id: i64,
}

impl Drop for ReportPermit {
    fn drop(&mut self) {
        if let Ok(mut clients) = self.admission.0.lock() {
            clients.remove(&self.client_id);
        }
    }
}

#[derive(Serialize)]
struct Usage {
    label: String,
    cpu_usec: Option<u64>,
    memory_bytes: Option<u64>,
    read_bytes: Option<u64>,
    write_bytes: Option<u64>,
    tasks: Option<u64>,
}

#[derive(Serialize)]
struct Report {
    supported: bool,
    groups: Vec<Usage>,
}

pub(crate) async fn report(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let (user, client_id) = validate::resource_usage_params(params)?;
    let permit = ops.resource_usage_admission.try_acquire(client_id)?;
    let fs = ops.fs.clone();
    let user = user.to_owned();
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let work = spawn_blocking(move || {
        let _permit = permit;
        validate::username_at(&user, &fs.system_path("/etc/passwd"))?;
        collect(&fs, &user).map(|report| json!(report))
    });
    timeout_at(deadline, work)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "cannot collect resource usage"))?
}

fn collect(fs: &FsRoot, user: &str) -> Result<Report, ResponseError> {
    let (owner, _) = account::ready_account(fs, user)?;
    let root = Path::new(account_slice::CGROUP_ROOT);
    if let Err(error) = fs.open_trusted_file(&root.join("cgroup.controllers"), 0o022) {
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(Report {
                supported: false,
                groups: Vec::new(),
            });
        }
        return Err(ResponseError::new(
            ErrorCode::Internal,
            "cannot read cgroup hierarchy",
        ));
    }

    // Use the managed account identity and root-owned manifests. Never read the
    // shared service slice or resolve a path supplied by a tenant.
    let uid_slice = root
        .join("user.slice")
        .join(format!("user-{}.slice", owner.uid));
    let mut groups: Vec<_> = sample(fs, &uid_slice, "Account sessions".to_owned())
        .into_iter()
        .collect();
    groups.extend(sample(
        fs,
        &account_slice::cgroup(user),
        "Hosting account".to_owned(),
    ));
    // UIDs are reserved across account deletion. A legacy username slice may
    // still contain counters from a previous owner of that name.
    let laravel_slice = root
        .join("lpanel.slice")
        .join(appinstall::laravel_slice(owner.uid));
    groups.extend(sample(
        fs,
        &laravel_slice,
        "Laravel workers and schedules".to_owned(),
    ));
    let system = root.join("system.slice");
    for (unit, label) in hosted_runtime::usage_units(fs, user)?
        .into_iter()
        .chain(cron::usage_units(fs, user)?)
    {
        let migrated = account_slice::cgroup(user).join(&unit);
        groups.extend(
            sample(fs, &migrated, label.clone()).or_else(|| sample(fs, &system.join(unit), label)),
        );
    }
    if account::ready_account(fs, user)?.0 != owner {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "hosting account changed",
        ));
    }
    Ok(Report {
        supported: true,
        groups,
    })
}

fn sample(fs: &FsRoot, path: &Path, label: String) -> Option<Usage> {
    // Keep the directory open so a restarting unit can't mix counters from
    // multiple instances of the same unit name in this sample.
    let directory = fs.trusted_directory(path).ok()?;
    let cpu_usec = read_stat(&directory, "cpu.stat").and_then(|stat| {
        stat.lines()
            .find_map(|line| line.strip_prefix("usage_usec "))?
            .trim()
            .parse()
            .ok()
    });
    let memory_bytes =
        read_stat(&directory, "memory.current").and_then(|stat| stat.trim().parse().ok());
    let io = read_stat(&directory, "io.stat").and_then(|stat| io_totals(&stat));
    let tasks = read_stat(&directory, "pids.current").and_then(|stat| stat.trim().parse().ok());
    (cpu_usec.is_some() || memory_bytes.is_some() || io.is_some() || tasks.is_some()).then_some(
        Usage {
            label,
            cpu_usec,
            memory_bytes,
            read_bytes: io.map(|(read, _)| read),
            write_bytes: io.map(|(_, write)| write),
            tasks,
        },
    )
}

fn read_stat(directory: &File, name: &str) -> Option<String> {
    let file = FsRoot::open_trusted_file_at(directory, OsStr::new(name), 0o022).ok()?;
    let mut stat = String::new();
    file.take(MAX_STAT_BYTES + 1)
        .read_to_string(&mut stat)
        .ok()?;
    (stat.len() as u64 <= MAX_STAT_BYTES).then_some(stat)
}

fn io_totals(stat: &str) -> Option<(u64, u64)> {
    let mut reads = 0u64;
    let mut writes = 0u64;
    for line in stat.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let (major, minor) = fields.next()?.split_once(':')?;
        major.parse::<u32>().ok()?;
        minor.parse::<u32>().ok()?;
        let mut read = None;
        let mut write = None;
        for field in fields {
            let (key, value) = field.split_once('=')?;
            match key {
                "rbytes" => read = Some(value.parse::<u64>().ok()?),
                "wbytes" => write = Some(value.parse::<u64>().ok()?),
                _ => (),
            }
        }
        reads = reads.saturating_add(read?);
        writes = writes.saturating_add(write?);
    }
    Some((reads, writes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth, site::agent_owner};

    fn fixture(fs: &FsRoot, path: &str, data: &str) {
        fs.private_directory(Path::new(path).parent().unwrap())
            .unwrap();
        fs.write_atomic(path, data.as_bytes(), 0o600, agent_owner())
            .unwrap();
    }

    fn alice_account(fs: &FsRoot, uid: u32) {
        fixture(
            fs,
            "/etc/passwd",
            &format!("alice:x:{uid}:{uid}:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n"),
        );
        fixture(fs, "/etc/group", &format!("alice:x:{uid}:\n"));
        fixture(fs, "/etc/shadow", "alice:!:20000:0:99999:7:::\n");
        fixture(
            fs,
            "/var/lib/lpanel-agent/accounts/alice.json",
            &json!({"disk_mb": null, "state": {
                "phase": "ready", "owner": {"uid": uid, "gid": uid},
                "suspended": false, "quota_enforced": false
            }})
            .to_string(),
        );
    }

    fn operations(fs: &FsRoot) -> Operations {
        Operations::new(
            fs.clone(),
            std::sync::Arc::new(FakeRunner::default()),
            RecoveryHealth::default(),
        )
    }

    #[tokio::test]
    async fn report_samples_only_managed_cgroups_for_the_requested_account() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        alice_account(&fs, 23001);
        let ops = operations(&fs);
        let usage = |params: Value| {
            let ops = &ops;
            async move {
                report(
                    ops,
                    params.as_object().unwrap(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
            }
        };
        let alice = json!({"user": "alice", "client_id": 31});
        assert_eq!(
            usage(alice.clone()).await.unwrap(),
            json!({"supported": false, "groups": []})
        );
        for params in [
            json!({"user":"../bob","client_id":31}),
            json!({"user":"alice","client_id":31,"unit":"php8.4-fpm.service"}),
            json!({"user":"alice"}),
            json!({"user":"alice","client_id":null}),
            json!({"user":"alice","client_id":0}),
            json!({"user":"alice","client_id":-1}),
            json!({"user":"alice","client_id":"31"}),
        ] {
            assert!(matches!(
                usage(params).await.unwrap_err().code,
                ErrorCode::Validation
            ));
        }

        fixture(&fs, "/sys/fs/cgroup/cgroup.controllers", "cpu memory io\n");
        fixture(
            &fs,
            "/sys/fs/cgroup/user.slice/user-23001.slice/cpu.stat",
            "user_usec 60\nusage_usec 90\n",
        );
        fixture(
            &fs,
            "/sys/fs/cgroup/user.slice/user-23001.slice/memory.current",
            "4096\n",
        );
        fixture(
            &fs,
            "/sys/fs/cgroup/user.slice/user-23002.slice/cpu.stat",
            "usage_usec 777\n",
        );
        fixture(
            &fs,
            "/sys/fs/cgroup/system.slice/php8.4-fpm.service/cpu.stat",
            "usage_usec 888\n",
        );
        fixture(
            &fs,
            "/sys/fs/cgroup/lpanel.slice/lpanel-23001.slice/memory.current",
            "8192\n",
        );
        let slice = account_slice::cgroup("alice").join("cpu.stat");
        fixture(&fs, slice.to_str().unwrap(), "usage_usec 120\n");
        let tasks = account_slice::cgroup("alice").join("pids.current");
        fixture(&fs, tasks.to_str().unwrap(), "6\n");
        fixture(
            &fs,
            "/sys/fs/cgroup/lpanel.slice/lpanel-23002.slice/memory.current",
            "16384\n",
        );
        let id = "a".repeat(32);
        let manifest = json!({"id": id, "user": "alice", "domain": "alice.example.test", "enabled": true,
            "executable": "/usr/bin/node", "spec": {"kind": "node", "version": "22.5.1", "path": "/app",
                "root": "apps/demo", "args": ["app.js"], "env": {}, "limits": {"memory_mb":128,"cpu_percent":25,"tasks_max":16}}});
        fixture(
            &fs,
            &format!("/var/lib/lpanel-agent/hosted-runtime/alice-app-{id}.json"),
            &manifest.to_string(),
        );
        fixture(
            &fs,
            &format!("/sys/fs/cgroup/system.slice/lpanel-hosted-{id}.service/io.stat"),
            "8:0 rbytes=7 wbytes=0 rios=1\n259:0 wbytes=40 rbytes=10 dbytes=0\n",
        );
        let outside = root
            .path()
            .join("sys/fs/cgroup/user.slice/user-23002.slice/cpu.stat");
        let fake_stat = root.path().join(format!(
            "sys/fs/cgroup/system.slice/lpanel-hosted-{id}.service/cpu.stat"
        ));
        symlink(outside, fake_stat).unwrap();
        let other_id = "b".repeat(32);
        fixture(
            &fs,
            &format!("/var/lib/lpanel-agent/hosted-runtime/bob-app-{other_id}.json"),
            "unreadable if incorrectly selected",
        );
        fixture(
            &fs,
            &format!("/sys/fs/cgroup/system.slice/lpanel-hosted-{other_id}.service/cpu.stat"),
            "usage_usec 999\n",
        );

        let migrated =
            account_slice::cgroup("alice").join(format!("lpanel-hosted-{id}.service/io.stat"));
        fixture(
            &fs,
            migrated.to_str().unwrap(),
            "8:0 rbytes=7 wbytes=0 rios=1\n259:0 wbytes=40 rbytes=10 dbytes=0\n",
        );
        fixture(
            &fs,
            &format!("/sys/fs/cgroup/system.slice/lpanel-hosted-{id}.service/io.stat"),
            "8:0 rbytes=999 wbytes=999\n",
        );

        assert_eq!(
            usage(alice).await.unwrap(),
            json!({"supported": true, "groups": [
                {"label":"Account sessions", "cpu_usec":90,"memory_bytes":4096,"read_bytes":null,"write_bytes":null,"tasks":null},
                {"label":"Hosting account", "cpu_usec":120,"memory_bytes":null,"read_bytes":null,"write_bytes":null,"tasks":6},
                {"label":"Laravel workers and schedules", "cpu_usec":null,"memory_bytes":8192,"read_bytes":null,"write_bytes":null,"tasks":null},
                {"label":"alice.example.test/app", "cpu_usec":null,"memory_bytes":null,"read_bytes":17,"write_bytes":40,"tasks":null},
            ]})
        );
    }

    #[test]
    fn reused_username_cannot_read_prior_laravel_counters() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        alice_account(&fs, 23001);
        fixture(&fs, "/sys/fs/cgroup/cgroup.controllers", "cpu memory io\n");
        fixture(
            &fs,
            "/sys/fs/cgroup/lpanel.slice/lpanel-alice.slice/cpu.stat",
            "usage_usec 111\n",
        );
        fixture(
            &fs,
            "/sys/fs/cgroup/lpanel.slice/lpanel-23001.slice/cpu.stat",
            "usage_usec 222\n",
        );
        let prior = collect(&fs, "alice").unwrap();
        assert_eq!(prior.groups.len(), 1);
        assert_eq!(prior.groups[0].cpu_usec, Some(222));

        // Recreate alice with a fresh UID while both prior slices still exist.
        alice_account(&fs, 23002);
        assert!(collect(&fs, "alice").unwrap().groups.is_empty());
        fixture(
            &fs,
            "/sys/fs/cgroup/lpanel.slice/lpanel-23002.slice/cpu.stat",
            "usage_usec 333\n",
        );
        let current = collect(&fs, "alice").unwrap();
        assert_eq!(current.groups.len(), 1);
        assert_eq!(current.groups[0].cpu_usec, Some(333));
    }

    #[tokio::test]
    async fn report_admission_limits_each_client_across_accounts_and_caps_total_work() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        alice_account(&fs, 23001);
        let ops = operations(&fs);
        let admission = &ops.resource_usage_admission;
        let request = |client_id, user| {
            let ops = &ops;
            async move {
                report(
                    ops,
                    json!({"user": user, "client_id": client_id})
                        .as_object()
                        .unwrap(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
            }
        };
        let alice = admission.try_acquire(1).unwrap();
        assert!(matches!(
            request(1, "anotheraccount").await.unwrap_err().code,
            ErrorCode::Conflict
        ));
        assert!(request(2, "alice").await.is_ok());

        let others = [2, 3, 4].map(|id| admission.try_acquire(id).unwrap());
        assert!(matches!(
            request(5, "alice").await.unwrap_err().code,
            ErrorCode::Conflict
        ));
        drop(alice);
        assert!(request(5, "alice").await.is_ok());
        assert!(request(1, "alice").await.is_ok());
        drop(others);
    }

    #[test]
    fn empty_io_stats_are_distinct_from_unreadable_or_invalid_counters() {
        assert_eq!(io_totals("\n"), Some((0, 0)));
        assert_eq!(io_totals("8:0 rbytes=12 wbytes=invalid"), None);
        assert_eq!(io_totals("8:0 rbytes=12"), None);
    }
}
