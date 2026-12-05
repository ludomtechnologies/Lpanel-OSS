use std::{ffi::OsStr, io, path::Path, time::Duration};

use lpanel_proto::validate::GuardSeverity;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    runtime::Handle,
    time::{Instant, timeout_at},
};
use yara::{Compiler, Rules, ScanFlags};

use crate::fs_root::FsRoot;

const CLAMD_SOCKET: &str = "/run/clamav/clamd.ctl";
const CLAMD_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Detection {
    pub(super) rule: String,
    pub(super) severity: GuardSeverity,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) detect_only: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ClamStatus {
    #[default]
    Unknown,
    Unavailable,
    Active,
    Failed,
}

pub(super) fn compile() -> io::Result<Rules> {
    let mut rules = Compiler::new()
        .map_err(io::Error::other)?
        .add_rules_str(include_str!("rules/community.yar"))
        .and_then(|compiler| compiler.add_rules_str(include_str!("rules/lpanel.yar")))
        .map_err(io::Error::other)?
        .compile_rules()
        .map_err(io::Error::other)?;
    rules.set_flags(ScanFlags::FAST_MODE | ScanFlags::NO_TRYCATCH);
    Ok(rules)
}

pub(super) fn yara(rules: &Rules, path: &Path, bytes: &[u8]) -> io::Result<Vec<Detection>> {
    let cron = path.components().any(|part| {
        matches!(
            part.as_os_str().to_str(),
            Some("cron" | ".cron" | "crontab" | ".crontab" | "cron.d")
        )
    }) || path.extension() == Some(OsStr::new("cron"));
    let ssh = matches!(
        path.to_str(),
        Some(".ssh/authorized_keys" | ".ssh/authorized_keys2")
    );
    Ok(rules
        .scan_mem(bytes, 1)
        .map_err(io::Error::other)?
        .into_iter()
        .filter(|rule| {
            (!rule.tags.contains(&"ssh") || ssh) && (!rule.tags.contains(&"cron") || cron)
        })
        .map(|rule| Detection {
            rule: format!("yara:{}", rule.identifier),
            detect_only: rule.tags.contains(&"detect_only"),
            severity: if rule.tags.contains(&"high") {
                GuardSeverity::High
            } else if rule.tags.contains(&"medium") {
                GuardSeverity::Medium
            } else {
                GuardSeverity::Low
            },
        })
        .collect())
}

pub(super) struct Clamav {
    pub(super) status: ClamStatus,
    connect_failed: bool,
}

impl Clamav {
    pub(super) fn new(status: ClamStatus) -> Self {
        Self {
            status,
            connect_failed: false,
        }
    }

    pub(super) fn scan(
        &mut self,
        fs: &FsRoot,
        bytes: &[u8],
        deadline: Instant,
    ) -> io::Result<Option<Detection>> {
        if self.connect_failed {
            return if self.status == ClamStatus::Failed {
                Err(io::Error::other("Guard ClamAV could not connect"))
            } else {
                Ok(None)
            };
        }
        let socket = fs.system_path(CLAMD_SOCKET);
        Handle::current().block_on(async {
            // Bound connection and stream I/O together for each file. Only a
            // connection failure defers further probes until the next batch.
            let deadline = deadline.min(Instant::now() + CLAMD_TIMEOUT);
            let stream = match timeout_at(deadline, UnixStream::connect(socket)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error))
                    if error.kind() == io::ErrorKind::NotFound
                        && matches!(self.status, ClamStatus::Unknown | ClamStatus::Unavailable) =>
                {
                    self.connect_failed = true;
                    self.status = ClamStatus::Unavailable;
                    return Ok(None);
                }
                error => {
                    self.connect_failed = true;
                    return Err(self.failed(format_args!("{error:?}")));
                }
            };
            match timeout_at(deadline, scan_stream(stream, bytes)).await {
                Ok(Ok(rule)) => {
                    if self.status != ClamStatus::Failed {
                        self.status = ClamStatus::Active;
                    }
                    Ok(rule)
                }
                error => Err(self.failed(format_args!("{error:?}"))),
            }
        })
    }

    fn failed(&mut self, error: std::fmt::Arguments<'_>) -> io::Error {
        if self.status != ClamStatus::Failed {
            tracing::warn!(%error, "Guard ClamAV scan failed");
        }
        self.status = ClamStatus::Failed;
        io::Error::other("Guard ClamAV did not return a verdict")
    }
}

async fn scan_stream(mut stream: UnixStream, bytes: &[u8]) -> io::Result<Option<Detection>> {
    stream.write_all(b"zINSTREAM\0").await?;
    for chunk in bytes.chunks(64 * 1024) {
        stream
            .write_all(&(chunk.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(chunk).await?;
    }
    stream.write_all(&0u32.to_be_bytes()).await?;

    let mut response = Vec::new();
    let mut buffer = [0; 256];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 || response.len() + count > 1024 {
            return Err(io::Error::other("invalid ClamAV response length"));
        }
        response.extend_from_slice(&buffer[..count]);
        if response.ends_with(b"\0") {
            break;
        }
    }
    let response =
        std::str::from_utf8(&response[..response.len() - 1]).map_err(io::Error::other)?;
    if response == "stream: OK" {
        return Ok(None);
    }
    let rule = response
        .strip_prefix("stream: ")
        .and_then(|text| text.strip_suffix(" FOUND"))
        .filter(|rule| !rule.is_empty() && !rule.contains(char::is_control))
        .ok_or_else(|| io::Error::other("ClamAV did not return a scan verdict"))?;
    Ok(Some(Detection {
        rule: format!("clamav:{rule}"),
        severity: GuardSeverity::High,
        detect_only: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn streams_inert_fixture_bytes_and_reads_clamd_signature() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let stub = tokio::spawn(async move {
            let mut command = [0; 10];
            server.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"zINSTREAM\0");
            let mut len = [0; 4];
            server.read_exact(&mut len).await.unwrap();
            let mut content = vec![0; u32::from_be_bytes(len) as usize];
            server.read_exact(&mut content).await.unwrap();
            assert_eq!(content, b"LPANEL-INERT-ANTIVIRUS-TEST");
            server.read_exact(&mut len).await.unwrap();
            assert_eq!(len, [0; 4]);
            server
                .write_all(b"stream: Inert-Test-Signature FOUND\0")
                .await
                .unwrap();
        });
        let detection = scan_stream(client, b"LPANEL-INERT-ANTIVIRUS-TEST")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(detection.severity, GuardSeverity::High);
        assert_eq!(detection.rule, "clamav:Inert-Test-Signature");
        stub.await.unwrap();
    }
}
