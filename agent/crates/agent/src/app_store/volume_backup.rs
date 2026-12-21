use std::io::{Seek, SeekFrom};

use flate2::bufread::GzDecoder;

use super::*;

const TIMEOUT: Duration = Duration::from_secs(150);

pub(super) fn backup_path(app: App) -> PathBuf {
    Path::new(STATE).join(format!("{}.tar.gz", app.name()))
}

fn staging_name(app: App) -> String {
    format!(".{}-volume-export", app.name())
}

pub(super) fn discard_partial(fs: &FsRoot, app: App) -> Result<(), ResponseError> {
    fs.remove_file(&Path::new(STATE).join(staging_name(app)))
        .map_err(fs_error)
}

pub(super) fn volume_tool(program: &str, args: &[&str], app: App, blue: bool) -> Command {
    runtime::podman(["unshare", program], TIMEOUT)
        .args(args.iter().copied())
        .args([storage::volume(app, blue)])
}

fn verify_archive(file: &mut File, limit: u64, deadline: Instant) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid app volume archive");
    let compressed = file.metadata()?.len();
    if compressed == 0 || compressed > limit {
        return Err(invalid());
    }
    file.rewind()?;
    let mut decoder = GzDecoder::new(io::BufReader::new(&mut *file));
    let mut total = 0;
    let mut zeros = 0;
    let mut buffer = [0; 32 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let n = decoder.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            return Err(invalid());
        }
        let trailing = buffer[..n]
            .iter()
            .rev()
            .take_while(|&&byte| byte == 0)
            .count();
        zeros = if trailing == n {
            zeros + trailing
        } else {
            trailing
        };
    }
    // gzip validates the CRC. tar terminates with at least two zero blocks.
    if !total.is_multiple_of(512)
        || zeros < 1024
        || decoder.into_inner().stream_position()? != compressed
    {
        return Err(invalid());
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(())
}

pub(super) async fn save_backup(
    ops: &Operations,
    app: App,
    live: &Deployment,
    limit: u64,
    deadline: Instant,
) -> Result<File, ResponseError> {
    let dir = ops
        .fs
        .durable_private_directory(Path::new(STATE))
        .map_err(fs_error)?;
    let archive = tempfile::Builder::new()
        .prefix(&staging_name(app))
        .rand_bytes(0)
        .tempfile_in(directory_path(&dir))
        .map_err(fs_error)?;
    let message = "App volume export failed or exceeded its storage budget.";
    let result = run_tool(
        ops,
        app,
        runtime::Tool::Export,
        volume_tool(
            "/usr/bin/tar",
            &[
                "--create",
                "--gzip",
                "--file=-",
                "--format=posix",
                "--sparse",
                "--one-file-system",
                "--directory",
            ],
            app,
            live.blue,
        )
        .args(["."])
        .with_output_file(archive.as_file().try_clone().map_err(fs_error)?),
        deadline,
        message,
        Some(limit),
    )
    .await?;
    if !result.status.success() || archive.as_file().metadata().map_err(fs_error)?.len() > limit {
        return Err(failure(message));
    }
    let mut verify = archive.as_file().try_clone().map_err(fs_error)?;
    tokio::task::spawn_blocking(move || verify_archive(&mut verify, limit, deadline))
        .await
        .map_err(|_| failure("Could not verify the app volume backup."))?
        .map_err(|_| failure("The app volume backup is incomplete or unsupported."))?;
    archive.as_file().sync_all().map_err(fs_error)?;
    let name = backup_path(app);
    archive
        .persist(directory_path(&dir).join(name.file_name().ok_or_else(|| failure(message))?))
        .map_err(|error| fs_error(error.error))?;
    dir.sync_all().map_err(fs_error)?;
    ops.fs.open_trusted_file(&name, 0o077).map_err(fs_error)
}

pub(super) async fn import_volume(
    ops: &Operations,
    app: App,
    blue: bool,
    archive: File,
    limit: u64,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let message = "Could not populate the candidate app volume.";
    let result = run_tool(
        ops,
        app,
        runtime::Tool::Import,
        volume_tool(
            "/usr/bin/tar",
            &[
                "--extract",
                "--gzip",
                "--file=-",
                "--numeric-owner",
                "--no-overwrite-dir",
                "--directory",
            ],
            app,
            blue,
        )
        .with_input_file(archive),
        deadline,
        message,
        Some(limit),
    )
    .await?;
    if result.status.success() {
        Ok(())
    } else {
        Err(failure(message))
    }
}
