use std::{
    fs,
    io::{self, Read},
    path::Path,
    time::Duration,
};

use lpanel_proto::ResponseError;
use tokio::time::Instant;

use super::component::{command_error, fs_error, run};
use crate::{command::Command, operations::Operations, php_versions::fetch_distribution_package};

const BINARY_LIMIT: u64 = 4 * 1024 * 1024;

pub(super) async fn fetch_tool(
    ops: &Operations,
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    let staging = tempfile::tempdir().map_err(fs_error)?;
    fetch_distribution_package(ops, "busybox-static", staging.path(), deadline).await?;
    let mut files = fs::read_dir(staging.path()).map_err(fs_error)?;
    let archive = files
        .next()
        .transpose()
        .map_err(fs_error)?
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "deb"))
        .filter(|_| files.next().is_none())
        .ok_or_else(|| command_error("Locate the downloaded BusyBox archive"))?;
    let payload = run(
        ops.runner.as_ref(),
        Command::new("/usr/bin/dpkg-deb", Duration::from_secs(15))
            .args([Path::new("--fsys-tarfile"), &archive.path()])
            .stdout_limit(8 * 1024 * 1024)
            .stop_after_stdout_limit(),
        deadline,
        "Read the BusyBox archive",
    )
    .await?;
    extract_tool(&payload).map_err(fs_error)
}

fn extract_tool(payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut package = tar::Archive::new(payload);
    let mut binary = None;
    for entry in package.entries()? {
        let mut entry = entry?;
        let path = entry.path()?;
        let path = path.strip_prefix(".").unwrap_or(&path);
        if path != Path::new("bin/busybox") && path != Path::new("usr/bin/busybox") {
            continue;
        }
        if binary.is_some() || !entry.header().entry_type().is_file() || entry.size() > BINARY_LIMIT
        {
            return Err(io::Error::other("unexpected BusyBox package contents"));
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if !bytes.starts_with(b"\x7fELF") {
            return Err(io::Error::other(
                "BusyBox package does not contain an ELF executable",
            ));
        }
        binary = Some(bytes);
    }
    binary.ok_or_else(|| io::Error::other("BusyBox binary is missing from its package"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_the_expected_executable() {
        let mut archive = tar::Builder::new(Vec::new());
        for (name, contents) in [
            ("etc/passwd", &b"unrelated"[..]),
            ("usr/bin/busybox", &b"\x7fELFfixture"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o755);
            archive.append_data(&mut header, name, contents).unwrap();
        }
        assert_eq!(
            extract_tool(&archive.into_inner().unwrap()).unwrap(),
            b"\x7fELFfixture"
        );
        assert!(extract_tool(b"broken archive").is_err());
    }
}
