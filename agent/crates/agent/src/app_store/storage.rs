use nix::sys::statfs::fstatfs;

use crate::project_quota::{self, Capacity, FS_XFLAG_PROJINHERIT, XFS_SUPER_MAGIC};

use super::*;

const VOLUMES: &str = "/var/lib/lpanel-app-store/volumes";
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

pub(super) fn volume(app: App, blue: bool) -> PathBuf {
    project_path(app, blue).join("data")
}

fn project_path(app: App, blue: bool) -> PathBuf {
    let slot = if blue { "a" } else { "b" };
    Path::new(VOLUMES).join(format!("{}-{slot}", app.name()))
}

fn project_id(app: App, blue: bool) -> u32 {
    // Reserved for these six directories on the App Store filesystem.
    let index = match app {
        App::N8n => 0,
        App::Ghost => 1,
        App::UptimeKuma => 2,
    };
    0x4c50_0100 + 2 * index + u32::from(blue)
}

fn capacity(mib: u32) -> Capacity {
    let mib = u64::from(mib);
    Capacity {
        bytes: mib * MIB,
        inodes: mib * 32,
    }
}

pub(super) fn archive_limit(mib: u32) -> u64 {
    let quota = capacity(mib);
    // Allow room for tar headers, sparse maps, alignment and gzip overhead.
    quota.bytes + quota.inodes * (16 * 1024) + MIB
}

pub(super) fn file_limit(mib: u32) -> u64 {
    capacity(mib).bytes
}

pub(super) fn provision(
    ops: &Operations,
    app: App,
    blue: bool,
    mib: u32,
    install: bool,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let path = project_path(app, blue);
    let owner = account(fs, app)?.ok_or_else(|| failure("The app account is missing."))?;
    let result = (|| {
        if install {
            fs.ensure_public_directory(Path::new(VOLUMES))?;
        }
        let store = fs.trusted_directory(Path::new(VOLUMES))?;
        let root = agent_owner();
        if install {
            directory(fs, &path, root.uid, root.gid, 0o755)?;
        }
        let dir = fs.trusted_directory(&path)?;
        if store.metadata()?.dev() != dir.metadata()?.dev() {
            return Err(io::Error::other(
                "volume project is on a different filesystem",
            ));
        }
        let project = project_id(app, blue);
        let limits = capacity(mib);
        #[cfg(test)]
        let fake = ops.app_store_test_quota;
        #[cfg(not(test))]
        let fake = false;
        if !fake {
            prepare_project(&store, &dir, project, limits, install)?;
        }
        let data = volume(app, blue);
        if install && !fs.path_exists(&data)? {
            directory(fs, &data, owner.uid, owner.gid, 0o700)?;
        }
        let child = File::from(openat(
            &dir,
            "data",
            OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_RDONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?);
        let metadata = child.metadata()?;
        if metadata.dev() != dir.metadata()?.dev() {
            return Err(io::Error::other("volume data is on a different filesystem"));
        }
        if !fake {
            verify_project(&child, project)?;
        }
        if install && metadata.uid() == root.uid {
            // Recover a directory created just before the agent lost power.
            directory(fs, &data, owner.uid, owner.gid, 0o700)?;
        }
        Ok(())
    })();
    result.map_err(|error| {
        tracing::warn!(app = app.name(), %error, "could not verify app volume quota");
        conflict("App volumes require XFS with enforced project quotas at /var/lib/lpanel-app-store/volumes.")
    })
}

fn prepare_project(
    store: &File,
    dir: &File,
    project: u32,
    limits: Capacity,
    install: bool,
) -> io::Result<()> {
    if fstatfs(store)?.filesystem_type() != XFS_SUPER_MAGIC || !project_quota::enforced(store)? {
        return Err(io::Error::other("XFS project quotas are not enforced"));
    }
    let mut attrs = project_quota::attrs(dir)?;
    if install && attrs.project == 0 && std::fs::read_dir(directory_path(dir))?.next().is_none() {
        project_quota::set_quota(store, project, limits)?;
        attrs.project = project;
        attrs.flags |= FS_XFLAG_PROJINHERIT;
        project_quota::set_attrs(dir, &attrs)?;
        dir.sync_all()?;
    }
    verify_project(dir, project)?;
    let (existing, _) = project_quota::get_quota(store, project)?;
    if existing != limits && install {
        project_quota::set_quota(store, project, limits)?;
    } else if existing != limits {
        return Err(io::Error::other(
            "volume quota does not match the deployment limit",
        ));
    }
    Ok(())
}

fn verify_project(dir: &File, project: u32) -> io::Result<()> {
    let attrs = project_quota::attrs(dir)?;
    if attrs.project != project || attrs.flags & FS_XFLAG_PROJINHERIT == 0 {
        return Err(io::Error::other("volume is outside its quota project"));
    }
    Ok(())
}

fn has_space(fs: &FsRoot, path: &str, needed: Capacity) -> Result<bool, ResponseError> {
    let [total, free, inodes, free_inodes] = fs.mount_usage(path).map_err(fs_error)?;
    Ok(free >= GIB.max(total / 10).saturating_add(needed.bytes)
        && (inodes == 0 || free_inodes >= 1024.max(inodes / 10).saturating_add(needed.inodes)))
}

pub(super) fn preflight(
    ops: &Operations,
    app: App,
    live: &Deployment,
    update: bool,
) -> Result<u64, ResponseError> {
    provision(ops, app, live.blue, live.volume_mib, false)?;
    let fs = &ops.fs;
    // The caller has settled the export unit, so an interrupted attempt can no
    // longer write to this file. Reclaim its space before estimating capacity.
    volume_backup::discard_partial(fs, app)?;
    let archive = archive_limit(live.volume_mib);
    let backup_need = Capacity {
        bytes: archive,
        inodes: 1,
    };
    if !has_space(fs, STATE, backup_need)? {
        return Err(conflict(
            "Insufficient free storage for an app volume backup.",
        ));
    }
    if update {
        provision(ops, app, !live.blue, live.volume_mib, false)?;
        let mut need = capacity(live.volume_mib);
        let volumes = fs.trusted_directory(Path::new(VOLUMES)).map_err(fs_error)?;
        let backups = fs.trusted_directory(Path::new(STATE)).map_err(fs_error)?;
        if volumes.metadata().map_err(fs_error)?.dev()
            == backups.metadata().map_err(fs_error)?.dev()
        {
            need.bytes += backup_need.bytes;
            need.inodes += backup_need.inodes;
        }
        if !has_space(fs, VOLUMES, need)? {
            return Err(conflict(
                "Insufficient free storage for a second copy of the app volume.",
            ));
        }
    }
    Ok(archive)
}
