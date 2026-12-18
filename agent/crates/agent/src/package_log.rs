use std::{
    collections::VecDeque,
    future::Future,
    io::Read,
    path::Path,
    process::Output,
    sync::{Arc, Mutex},
};

use serde::Serialize;

use crate::fs_root::FsRoot;

const MAX_JOBS: usize = 12;
const MAX_LINES: usize = 5_000;
const MAX_BYTES: usize = 256 * 1024;
const MAX_LINE: usize = 2048;
const ERROR_LINES: usize = 20;
const ERROR_BYTES: usize = 2048;

type Sink = Arc<Mutex<JobLog>>;

tokio::task_local! {
    static CURRENT: Option<Sink>;
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Phase,
    Command,
    Output,
}

#[derive(Clone, Serialize)]
struct Line {
    kind: Kind,
    text: String,
}

#[derive(Default)]
pub(crate) struct JobLog {
    lines: VecDeque<Line>,
    bytes: usize,
    trimmed: u64,
    hostname: String,
}

impl JobLog {
    fn push(&mut self, kind: Kind, line: &str) {
        let text = clean(line);
        if text.is_empty() {
            return;
        }
        self.bytes += text.len();
        self.lines.push_back(Line { kind, text });
        while self.bytes > MAX_BYTES || self.lines.len() > MAX_LINES {
            if let Some(old) = self.lines.pop_front() {
                self.bytes -= old.text.len();
                self.trimmed = self.trimmed.saturating_add(1);
            }
        }
    }
}

fn clean(line: &str) -> String {
    let line: String = line.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'))
        .collect();
    let redacted = line
        .split_inclusive(char::is_whitespace)
        .map(redact_url)
        .collect::<String>();
    let end = redacted.floor_char_boundary(MAX_LINE);
    redacted[..end].trim_end().to_owned()
}

fn redact_url(word: &str) -> String {
    let Some((prefix, rest)) = word.split_once("://") else {
        return word.to_owned();
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end();
    let host = authority.rsplit('@').next().unwrap_or_default();
    // APT sources and proxies may use authenticated URLs. Retain the host
    // while removing credentials, paths, queries and fragments.
    let suffix = &word[word.trim_end().len()..];
    format!("{prefix}://{host}{suffix}")
}

#[derive(Default)]
pub(crate) struct PackageLogs(Mutex<VecDeque<(u64, Sink)>>);

impl PackageLogs {
    pub(crate) fn start(&self, fs: &FsRoot, id: u64) -> Option<Sink> {
        let mut jobs = self.0.lock().ok()?;
        if jobs
            .iter()
            .any(|(job, sink)| *job == id && Arc::strong_count(sink) > 1)
        {
            return None;
        }
        jobs.retain(|(job, _)| *job != id);
        if jobs.len() >= MAX_JOBS {
            let oldest = jobs
                .iter()
                .position(|(_, sink)| Arc::strong_count(sink) == 1)?;
            jobs.remove(oldest);
        }
        let mut hostname = String::new();
        if let Ok(file) = fs.open_trusted_file(Path::new("/etc/hostname"), 0o022) {
            let _ = file.take(256).read_to_string(&mut hostname);
        }
        let hostname = hostname.trim();
        let hostname = if !hostname.is_empty()
            && hostname
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        {
            hostname.to_owned()
        } else {
            "server".to_owned()
        };
        let sink = Arc::new(Mutex::new(JobLog {
            hostname,
            ..JobLog::default()
        }));
        jobs.push_back((id, sink.clone()));
        Some(sink)
    }

    pub(crate) fn snapshot(&self, id: u64) -> serde_json::Value {
        let sink = self.0.lock().ok().and_then(|jobs| {
            jobs.iter()
                .find(|(job, _)| *job == id)
                .map(|(_, sink)| sink.clone())
        });
        if let Some(sink) = sink
            && let Ok(log) = sink.lock()
        {
            return serde_json::json!({"lines": log.lines, "trimmed": log.trimmed});
        }
        serde_json::json!({"lines": [], "trimmed": 0})
    }
}

pub(crate) async fn scope<T>(sink: Option<Sink>, task: impl Future<Output = T>) -> T {
    CURRENT.scope(sink, task).await
}

pub(crate) fn detach<T: Send + 'static>(
    task: impl Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::spawn(scope(sink(), task))
}

fn sink() -> Option<Sink> {
    CURRENT.try_with(Clone::clone).unwrap_or(None)
}

pub(crate) fn phase(text: &str) {
    if let Some(sink) = sink()
        && let Ok(mut log) = sink.lock()
    {
        log.push(Kind::Phase, text);
    }
}

pub(crate) fn report_failure(message: &str, output: &Output) -> String {
    report_failure_with_limits(message, output, ERROR_LINES, ERROR_BYTES)
}

pub(crate) fn report_failure_with_limits(
    message: &str,
    output: &Output,
    max_lines: usize,
    max_bytes: usize,
) -> String {
    let mut lines = VecDeque::<String>::new();
    let mut bytes = 0;
    // Give stderr the most space when the combined output exceeds the limit.
    for stream in [&output.stdout, &output.stderr] {
        let mut terminal = TerminalLines::default();
        let mut push = |line: &str| {
            let mut text = clean(line);
            text.truncate(text[..text.floor_char_boundary(max_bytes)].trim_end().len());
            if text.is_empty() {
                return;
            }
            bytes += text.len() + usize::from(!lines.is_empty());
            lines.push_back(text);
            while bytes > max_bytes || lines.len() > max_lines {
                if let Some(old) = lines.pop_front() {
                    bytes -= old.len() + 1;
                }
            }
        };
        // Captured output may start partway through a line, including a URL.
        let stream = if stream.len() == crate::command::MAX_CAPTURE_BYTES {
            stream
                .iter()
                .position(|byte| matches!(*byte, b'\n' | b'\r'))
                .map_or(&[][..], |end| &stream[end + 1..])
        } else {
            stream.as_slice()
        };
        terminal.feed(stream, &mut push);
        terminal.flush(push);
    }
    if let Some(sink) = sink()
        && let Ok(mut log) = sink.lock()
    {
        log.push(Kind::Phase, message);
        for line in &lines {
            log.push(Kind::Output, line);
        }
    }
    lines.make_contiguous().join("\n")
}

pub(crate) fn command(prompt: &str) -> Option<Sink> {
    let sink = sink()?;
    if let Ok(mut log) = sink.lock() {
        let prompt = format!("root@{}:~# {prompt}", log.hostname);
        log.push(Kind::Command, &prompt);
    }
    Some(sink)
}

#[derive(Default)]
enum Escape {
    #[default]
    Text,
    Start,
    Sequence,
    ControlString,
    ControlStringEnd,
}

pub(crate) struct OutputStream {
    sink: Sink,
    terminal: TerminalLines,
}

#[derive(Default)]
struct TerminalLines {
    line: Vec<u8>,
    escape: Escape,
}

impl OutputStream {
    pub(crate) fn new(sink: Sink) -> Self {
        Self {
            sink,
            terminal: TerminalLines::default(),
        }
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        let sink = &self.sink;
        self.terminal.feed(bytes, |line| log_output(sink, line));
    }
}

impl Drop for OutputStream {
    fn drop(&mut self) {
        let sink = &self.sink;
        self.terminal.flush(|line| log_output(sink, line));
    }
}

fn log_output(sink: &Sink, line: &str) {
    if let Ok(mut log) = sink.lock() {
        log.push(Kind::Output, line);
    }
}

impl TerminalLines {
    fn feed(&mut self, bytes: &[u8], mut push: impl FnMut(&str)) {
        for &byte in bytes {
            if matches!(byte, b'\n' | b'\r') {
                self.flush(&mut push);
                self.escape = Escape::Text;
                continue;
            }
            self.escape = match self.escape {
                Escape::Text if byte == 0x1b => Escape::Start,
                Escape::Text => {
                    if (byte >= 0x20 && byte != 0x7f || byte == b'\t')
                        && self.line.len() < MAX_LINE * 2
                    {
                        self.line.push(if byte == b'\t' { b' ' } else { byte });
                    }
                    Escape::Text
                }
                Escape::Start if byte == b'[' => Escape::Sequence,
                Escape::Start if matches!(byte, b']' | b'P' | b'X' | b'^' | b'_') => {
                    Escape::ControlString
                }
                Escape::Sequence if !(0x40..=0x7e).contains(&byte) => Escape::Sequence,
                Escape::ControlString if byte == 0x1b => Escape::ControlStringEnd,
                Escape::ControlString if byte != 0x07 => Escape::ControlString,
                Escape::ControlStringEnd if byte != b'\\' => Escape::ControlString,
                _ => Escape::Text,
            };
        }
    }

    fn flush(&mut self, mut push: impl FnMut(&str)) {
        if !self.line.is_empty() {
            push(&String::from_utf8_lossy(&self.line));
            self.line.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    #[test]
    fn failure_tail_keeps_recent_lines_within_both_limits() {
        let mut output = Output {
            status: std::process::ExitStatus::from_raw(100 << 8),
            stdout: "Older output\n".repeat(25).into_bytes(),
            stderr: b"Final error".to_vec(),
        };
        let tail = report_failure("Install failed.", &output);
        assert_eq!(tail.lines().count(), ERROR_LINES);
        assert!(tail.ends_with("Final error"));

        output.stdout = format!("{}\nRecent output\n", "λ".repeat(2048)).into_bytes();
        let tail = report_failure("Install failed.", &output);
        assert!(tail.len() <= ERROR_BYTES);
        assert_eq!(tail, "Recent output\nFinal error");
    }

    #[test]
    fn strips_controls_and_url_credentials_and_bounds_output_at_both_limits() {
        let sink = Arc::new(Mutex::new(JobLog::default()));
        let mut stream = OutputStream::new(sink.clone());
        stream.feed(b"\x1b[31");
        stream.feed(b"mInstalling\x1b[0m\x1b]8;;https://hidden\x07!\tGet https://user:secret@example.test/repo?token=secret\r");
        stream.feed(b"new\x00line\n");
        {
            let log = sink.lock().unwrap();
            assert_eq!(log.lines[0].text, "Installing! Get https://example.test");
            assert_eq!(log.lines[1].text, "newline");
        }
        for _ in 0..300 {
            stream.feed(&vec![b'a'; MAX_LINE * 4]);
            stream.feed(b"\n");
        }
        {
            let log = sink.lock().unwrap();
            assert!(log.trimmed > 0);
            assert!(log.bytes <= MAX_BYTES);
            assert_eq!(log.lines.back().unwrap().text.len(), MAX_LINE);
        }
        for _ in 0..MAX_LINES + 3 {
            stream.feed(b"x\n");
        }
        let log = sink.lock().unwrap();
        assert_eq!(log.lines.len(), MAX_LINES);
        assert_eq!(log.bytes, MAX_LINES);
    }
}
