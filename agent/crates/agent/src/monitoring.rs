use std::{
    collections::BTreeMap,
    fs,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::{
    sync::RwLock,
    task::spawn_blocking,
    time::{MissedTickBehavior, interval},
};

use crate::{fs_root::FsRoot, system_info};

type Metrics = BTreeMap<String, f64>;
type Counters<const N: usize> = BTreeMap<String, [u64; N]>;
pub(crate) type Latest = Arc<RwLock<Option<Sample>>>;

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sample {
    at: u64,
    values: Metrics,
}

struct Reading {
    now: Instant,
    at: u64,
    values: Metrics,
    cpu: Counters<2>,
    disk: Counters<4>,
    net: Counters<6>,
}

pub(crate) async fn sample(fs: FsRoot, latest: Latest) {
    let mut ticks = interval(Duration::from_secs(15));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut previous = None;
    loop {
        ticks.tick().await;
        let root = fs.clone();
        match spawn_blocking(move || Reading::collect(&root, Instant::now())).await {
            Ok(reading) => {
                *latest.write().await = Some(reading.sample(previous.as_ref()));
                previous = Some(reading);
            }
            Err(error) => tracing::warn!(%error, "could not collect monitoring metrics"),
        }
    }
}

impl Reading {
    fn collect(fs: &FsRoot, now: Instant) -> Self {
        let read = |path| fs::read_to_string(fs.system_path(path)).unwrap_or_default();
        let mut values = Metrics::new();
        if let Some(load) = system_info::load_averages(&read("/proc/loadavg")) {
            for (name, value) in ["load.1m", "load.5m", "load.15m"].into_iter().zip(load) {
                values.insert(name.to_owned(), value);
            }
        }
        let memory = read("/proc/meminfo");
        for (name, total, available) in [
            ("memory", "MemTotal:", "MemAvailable:"),
            ("swap", "SwapTotal:", "SwapFree:"),
        ] {
            if let (Some(total), Some(available)) = (
                system_info::memory_bytes(&memory, total),
                system_info::memory_bytes(&memory, available),
            ) {
                capacity(&mut values, name, total, available);
            }
        }

        let mountinfo = read("/proc/self/mountinfo");
        let postgres = crate::postgresql::STORAGE_PATHS
            .into_iter()
            .chain(std::iter::once(crate::postgresql::TEMP_STORAGE_PATH));
        for (device, mount) in std::iter::once(("root", "/".to_owned()))
            .chain(mountinfo.lines().filter_map(local_mount).take(255))
        {
            if let Ok(usage) = fs.mount_usage(&mount) {
                disk_capacity(&mut values, device, &mount, usage);
            }
        }
        for path in postgres {
            if let Ok(usage) = fs.mount_usage(path) {
                disk_capacity(&mut values, "postgresql", path, usage);
            }
        }
        Self {
            now,
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            values,
            cpu: read("/proc/stat")
                .lines()
                .filter_map(cpu)
                .take(1025)
                .collect(),
            disk: read("/proc/diskstats")
                .lines()
                .filter_map(disk)
                .take(256)
                .collect(),
            net: read("/proc/net/dev")
                .lines()
                .filter_map(network)
                .take(256)
                .collect(),
        }
    }

    fn sample(&self, previous: Option<&Self>) -> Sample {
        let mut values = self.values.clone();
        if let Some(previous) = previous {
            let elapsed = self.now.duration_since(previous.now).as_secs_f64();
            if (1.0..=60.0).contains(&elapsed) {
                for (name, [total, idle]) in &self.cpu {
                    if let Some([before_total, before_idle]) = previous.cpu.get(name)
                        && let Some(total) = total.checked_sub(*before_total)
                        && let Some(idle) = idle.checked_sub(*before_idle)
                        && total > 0
                        && idle <= total
                    {
                        values.insert(format!("cpu.{name}"), percent(total - idle, total));
                    }
                }
                rates(
                    &mut values,
                    "disk.io",
                    &self.disk,
                    &previous.disk,
                    elapsed,
                    [
                        "read_ops_per_s",
                        "read_bytes_per_s",
                        "write_ops_per_s",
                        "write_bytes_per_s",
                    ],
                );
                rates(
                    &mut values,
                    "network",
                    &self.net,
                    &previous.net,
                    elapsed,
                    [
                        "rx_bytes_per_s",
                        "rx_packets_per_s",
                        "rx_errors_per_s",
                        "tx_bytes_per_s",
                        "tx_packets_per_s",
                        "tx_errors_per_s",
                    ],
                );
            }
        }
        Sample {
            at: self.at,
            values,
        }
    }
}

fn label(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !name.chars().any(char::is_control)
}

fn local_mount(line: &str) -> Option<(&str, String)> {
    let (mount, source) = line.split_once(" - ")?;
    let mut fields = mount.split_whitespace();
    let device = fields.nth(2)?;
    let path = fields.nth(1)?;
    let mut fields = source.split_whitespace();
    let kind = fields.next()?;
    let source = fields.next()?;
    // Local block filesystems avoid probing network and userspace mounts.
    if !source.starts_with("/dev/")
        || matches!(kind, "fuse" | "fuseblk")
        || kind.starts_with("fuse.")
    {
        return None;
    }
    let path = path.replace("\\040", " ").replace("\\134", "\\");
    (path != "/" && path.starts_with('/') && label(&path) && label(device))
        .then_some((device, path))
}

fn cpu(line: &str) -> Option<(String, [u64; 2])> {
    let mut fields = line.split_whitespace();
    let suffix = fields.next()?.strip_prefix("cpu")?;
    if !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Guest time is already counted in user and nice.
    let ticks = numbers::<8>(fields)?;
    let total = ticks.into_iter().try_fold(0_u64, u64::checked_add)?;
    let idle = ticks[3].checked_add(ticks[4])?;
    let name = if suffix.is_empty() {
        "total".to_owned()
    } else {
        format!("core.{suffix}")
    };
    Some((name, [total, idle]))
}

fn disk(line: &str) -> Option<(String, [u64; 4])> {
    let mut fields = line.split_whitespace();
    let device = fields.nth(2)?;
    let values = numbers::<7>(fields)?;
    // Linux diskstats sectors are always 512 bytes.
    label(device).then(|| {
        (
            device.to_owned(),
            [
                values[0],
                values[2].saturating_mul(512),
                values[4],
                values[6].saturating_mul(512),
            ],
        )
    })
}

fn network(line: &str) -> Option<(String, [u64; 6])> {
    let (interface, fields) = line.split_once(':')?;
    let interface = interface.trim();
    let values = numbers::<11>(fields.split_whitespace())?;
    label(interface).then(|| {
        (
            interface.to_owned(),
            [
                values[0], values[1], values[2], values[8], values[9], values[10],
            ],
        )
    })
}

fn numbers<'a, const N: usize>(mut fields: impl Iterator<Item = &'a str>) -> Option<[u64; N]> {
    let mut result = [0; N];
    for value in &mut result {
        *value = fields.next()?.parse().ok()?;
    }
    Some(result)
}

fn percent(value: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        value as f64 * 100.0 / total as f64
    }
}

fn disk_capacity(
    values: &mut Metrics,
    device: &str,
    path: &str,
    [bytes, free_bytes, inodes, free_inodes]: [u64; 4],
) {
    capacity(
        values,
        &format!("disk.space.{device} {path}"),
        bytes,
        free_bytes,
    );
    if inodes > 0 {
        capacity(
            values,
            &format!("disk.inodes.{device} {path}"),
            inodes,
            free_inodes,
        );
    }
}

fn capacity(values: &mut Metrics, name: &str, total: u64, available: u64) {
    let used = total.saturating_sub(available);
    values.insert(format!("{name}.total"), total as f64);
    values.insert(format!("{name}.used"), used as f64);
    if total > 0 {
        values.insert(format!("{name}.percent"), percent(used, total));
    }
}

fn rates<const N: usize>(
    values: &mut Metrics,
    category: &str,
    current: &Counters<N>,
    previous: &Counters<N>,
    elapsed: f64,
    keys: [&str; N],
) {
    for (name, counters) in current {
        if let Some(previous) = previous.get(name) {
            for ((key, &after), &before) in keys.into_iter().zip(counters).zip(previous) {
                if let Some(delta) = after.checked_sub(before) {
                    values.insert(format!("{category}.{name}.{key}"), delta as f64 / elapsed);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_proc_gauges_and_calculates_counter_deltas() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        for folder in ["net", "self"] {
            fs::create_dir_all(proc.join(folder)).unwrap();
        }
        fs::create_dir(dir.path().join("local data")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        let put = |path, contents| fs::write(proc.join(path), contents).unwrap();
        put(
            "self/mountinfo",
            "50 29 8:1 / /local\\040data rw - ext4 /dev/sda1 rw\n\
             51 29 8:2 / /escape rw - ext4 /dev/sda2 rw\n",
        );
        put("loadavg", "0.44 0.36 0.30 1/200 910");
        put(
            "meminfo",
            "MemTotal: 400 kB\nMemAvailable: 200 kB\nSwapTotal: 100 kB\nSwapFree: 75 kB\n",
        );
        put(
            "stat",
            "cpu 100 20 0 100 5 0 0 0 10 0\ncpu0 50 10 0 50 0 0 0 0\n",
        );
        put("diskstats", "8 0 sda 10 0 20 0 10 0 20 0\n");
        put(
            "net/dev",
            " eth0: 100 10 8 0 0 0 0 0 200 20 2\n malformed\n",
        );
        let fs = FsRoot::new(dir.path()).unwrap();
        let start = Instant::now();
        let before = Reading::collect(&fs, start);
        assert!(!before.sample(None).values.contains_key("cpu.total"));

        put(
            "stat",
            "cpu 114 20 0 114 7 0 0 0 21 0\ncpu0 56 10 0 54 0 0 0 0\n",
        );
        put("diskstats", "8 0 sda 25 0 50 0 10 0 20 0\n");
        put("net/dev", " eth0: 400 40 1 0 0 0 0 0 350 35 17\n");
        let after = Reading::collect(&fs, start + Duration::from_secs(15));
        let values = after.sample(Some(&before)).values;
        for (key, expected) in [
            ("cpu.total", 14.0 / 30.0 * 100.0),
            ("cpu.core.0", 60.0),
            ("memory.used", 200.0 * 1024.0),
            ("swap.percent", 25.0),
            ("load.1m", 0.44),
            ("disk.io.sda.read_ops_per_s", 1.0),
            ("disk.io.sda.read_bytes_per_s", 1024.0),
            ("network.eth0.rx_bytes_per_s", 20.0),
            ("network.eth0.rx_packets_per_s", 2.0),
            ("network.eth0.tx_errors_per_s", 1.0),
        ] {
            assert!((values[key] - expected).abs() < 0.0001, "{key}");
        }
        assert!(!values.contains_key("network.eth0.rx_errors_per_s"));
        assert!(values["disk.space.root /.total"] > 0.0);
        assert!(values["disk.inodes.root /.total"] > 0.0);
        assert!(values["disk.space.8:1 /local data.total"] > 0.0);
        assert!(!values.contains_key("disk.space.8:2 /escape.total"));
    }

    #[test]
    fn collects_postgresql_data_wal_and_temporary_volume_threshold_metrics() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let paths = crate::postgresql::STORAGE_PATHS
            .into_iter()
            .chain([crate::postgresql::TEMP_STORAGE_PATH]);
        for path in paths.clone() {
            std::fs::create_dir_all(root.path().join(path.trim_start_matches('/'))).unwrap();
        }
        let metrics = Reading::collect(&fs, Instant::now()).sample(None).values;
        for path in paths {
            assert!(metrics.contains_key(&format!("disk.space.postgresql {path}.percent")));
            assert!(metrics.contains_key(&format!("disk.inodes.postgresql {path}.percent")));
        }
    }

    #[test]
    fn only_selects_local_device_mounts_and_decodes_paths() {
        assert_eq!(
            local_mount(r"50 29 8:0 / /home/web\040data ro - ext4 /dev/sda rw"),
            Some(("8:0", "/home/web data".to_owned()))
        );
        assert_eq!(
            local_mount("50 29 0:3 / /nfs ro - nfs backend:/vol rw"),
            None
        );
        assert_eq!(
            local_mount("50 29 0:3 / /share ro - fuse.sshfs /dev/notreal rw"),
            None
        );
    }
}
