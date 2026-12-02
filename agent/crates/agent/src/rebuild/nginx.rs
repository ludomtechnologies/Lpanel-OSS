use std::{
    collections::{BTreeMap, HashSet},
    ffi::{CString, OsStr},
    io::{self, Read},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use lpanel_proto::{ErrorCode, ResponseError};
use nix::libc;
use tokio::time::Instant;

use super::{DesiredFile, check_deadline, config_names};
use crate::fs_root::{FsRoot, file_path};

const MAIN_CONFIG: &str = "/etc/nginx/nginx.conf";
const CONFIG_PREFIX: &str = "/etc/nginx";
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

pub(super) fn check_includes(
    fs: &FsRoot,
    retained: &[PathBuf],
    rendered: &BTreeMap<&Path, &DesiredFile>,
    deletions: &[PathBuf],
    unmanaged_saved: &HashSet<PathBuf>,
    requested: &HashSet<String>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let main = Path::new(MAIN_CONFIG);
    let deletions: HashSet<_> = deletions.iter().map(PathBuf::as_path).collect();
    let mut pending: Vec<_> = retained
        .iter()
        .cloned()
        .chain(
            rendered
                .keys()
                .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
                .map(|path| path.to_path_buf()),
        )
        .map(|path| (path.clone(), path))
        .collect();
    match fs.path_exists(main) {
        Ok(true) => pending.push((main.to_path_buf(), main.to_path_buf())),
        Ok(false) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(include_error(main, error)),
    }

    let mut visited = HashSet::new();
    while let Some((source, path)) = pending.pop() {
        check_deadline(deadline)?;
        let saved_include = unmanaged_saved.contains(&path);
        let target = if rendered.contains_key(path.as_path()) {
            path
        } else {
            fs.resolved_config_path(&path).map_err(|error| {
                include_error(
                    &source,
                    format!("cannot resolve {}: {error}", path.display()),
                )
            })?
        };
        if deletions.contains(target.as_path()) {
            return Err(include_error(
                &source,
                format!("points to planned deletion {}", target.display()),
            ));
        }
        if !requested.is_empty() && (saved_include || unmanaged_saved.contains(&target)) {
            check_server_names(fs, &source, &target, requested, deadline)?;
        }
        if !visited.insert(target.clone()) {
            continue;
        }
        let disk_contents;
        let rendered_contents;
        let contents = if let Some(contents) = rendered.get(target.as_path()) {
            rendered_contents = contents.render(fs)?;
            rendered_contents.as_bytes()
        } else {
            disk_contents = read_config(fs, &target)?;
            &disk_contents
        };
        for include in includes(&target, contents, deadline)? {
            let path = file_path(&Path::new(CONFIG_PREFIX).join(OsStr::from_bytes(&include)))
                .map_err(|error| include_error(&target, error))?;
            if has_glob(path.as_os_str().as_bytes()) {
                for path in glob_paths(fs, &target, &path, deadline)? {
                    // A glob stops matching an unlinked file. A matched symlink
                    // remains and still needs its target.
                    if !deletions.contains(path.as_path()) {
                        pending.push((target.clone(), path));
                    }
                }
            } else {
                pending.push((target.clone(), path));
            }
        }
    }
    Ok(())
}

fn read_config(fs: &FsRoot, path: &Path) -> Result<Vec<u8>, ResponseError> {
    let mut contents = Vec::new();
    fs.open_trusted_file(path, 0o022)
        .and_then(|file| {
            file.take(MAX_CONFIG_BYTES as u64 + 1)
                .read_to_end(&mut contents)
        })
        .map_err(|error| include_error(path, error))?;
    if contents.len() > MAX_CONFIG_BYTES {
        return Err(include_error(path, "configuration exceeds the read limit"));
    }
    Ok(contents)
}

fn glob_paths(
    fs: &FsRoot,
    source: &Path,
    pattern: &Path,
    deadline: Instant,
) -> Result<Vec<PathBuf>, ResponseError> {
    let (parent, filename) = pattern
        .parent()
        .zip(pattern.file_name())
        .filter(|(parent, _)| {
            let bytes = parent.as_os_str().as_bytes();
            !has_glob(bytes) && !bytes.contains(&b'\\')
        })
        .ok_or_else(|| include_error(source, "cannot verify a glob with a nonliteral directory"))?;
    let pattern =
        CString::new(filename.as_bytes()).map_err(|error| include_error(source, error))?;
    let mut paths = Vec::new();
    for name in config_names(fs, parent).map_err(|error| include_error(source, error.message))? {
        check_deadline(deadline)?;
        let filename =
            CString::new(name.as_bytes()).map_err(|error| include_error(source, error))?;
        // SAFETY: Both arguments are live, NUL-terminated C strings.
        match unsafe { libc::fnmatch(pattern.as_ptr(), filename.as_ptr(), libc::FNM_PERIOD) } {
            0 => paths.push(parent.join(name)),
            libc::FNM_NOMATCH => (),
            error => return Err(include_error(source, format!("glob match failed: {error}"))),
        }
    }
    Ok(paths)
}

fn has_glob(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| matches!(byte, b'*' | b'?' | b'['))
}

fn includes(path: &Path, bytes: &[u8], deadline: Instant) -> Result<Vec<Vec<u8>>, ResponseError> {
    let mut paths = Vec::new();
    directives(path, bytes, deadline, |words, delimiter| {
        if words.first().is_some_and(|word| *word == b"include") {
            if delimiter != b';' || words.len() != 2 || words[1].is_empty() {
                return Err(include_error(path, "invalid include directive"));
            }
            paths.push(unescape(words[1]));
        }
        Ok(())
    })?;
    Ok(paths)
}

pub(super) fn check_server_names(
    fs: &FsRoot,
    source: &Path,
    target: &Path,
    requested: &HashSet<String>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if let Some(parent) = target.parent() {
        fs.trusted_directory(parent)
            .map_err(|error| include_error(source, error))?;
    }
    let contents = read_config(fs, target)?;
    directives(source, &contents, deadline, |words, _| {
        if let [b"server_name", names @ ..] = words {
            for name in names {
                check_deadline(deadline)?;
                let name = String::from_utf8_lossy(&unescape(name)).to_ascii_lowercase();
                let overlaps = if name.starts_with(['.', '*']) || name.ends_with(".*") {
                    // Only nginx wildcard names require a scan of desired names.
                    let mut overlaps = false;
                    for candidate in requested {
                        check_deadline(deadline)?;
                        if super::hosted_names_overlap(&name, candidate) {
                            overlaps = true;
                            break;
                        }
                    }
                    overlaps
                } else {
                    requested.contains(&name)
                };
                if overlaps {
                    return Err(super::unmanaged_conflict(source));
                }
            }
        }
        Ok(())
    })
}

fn directives(
    path: &Path,
    mut bytes: &[u8],
    deadline: Instant,
    mut visit: impl FnMut(&[&[u8]], u8) -> Result<(), ResponseError>,
) -> Result<(), ResponseError> {
    let mut words: Vec<&[u8]> = Vec::new();
    while let Some((&first, rest)) = bytes.split_first() {
        check_deadline(deadline)?;
        match first {
            b' ' | b'\t' | b'\r' | b'\n' => bytes = rest,
            b'#' => {
                bytes = rest
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(&[], |end| &rest[end + 1..])
            }
            b';' | b'{' | b'}' => {
                visit(&words, first)?;
                words.clear();
                bytes = rest;
            }
            _ => {
                let (word, remaining) = token(bytes)
                    .ok_or_else(|| include_error(path, "cannot parse configuration token"))?;
                words.push(word);
                bytes = remaining;
            }
        }
    }
    if !words.is_empty() {
        return Err(include_error(path, "unterminated configuration directive"));
    }
    Ok(())
}

fn token(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (quote, start) = match bytes.first()? {
        quote @ (b'\'' | b'"') => (Some(*quote), 1),
        _ => (None, 0),
    };
    let mut escaped = false;
    let mut variable = false;
    for (index, &byte) in bytes.iter().enumerate().skip(start) {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
        } else if let Some(quote) = quote {
            if byte == quote {
                let rest = &bytes[index + 1..];
                if rest.first().is_some_and(|byte| {
                    !matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b')')
                }) {
                    return None;
                }
                return Some((&bytes[start..index], rest));
            }
        } else if byte == b'{' && variable {
            continue;
        } else if matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{') {
            return Some(bytes.split_at(index));
        }
        variable = byte == b'$';
    }
    None
}

fn unescape(mut bytes: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(bytes.len());
    while let Some((&first, rest)) = bytes.split_first() {
        if let [b'\\', escaped, tail @ ..] = bytes {
            let decoded = match escaped {
                b'\\' | b'\'' | b'"' => Some(*escaped),
                b't' => Some(b'\t'),
                b'r' => Some(b'\r'),
                b'n' => Some(b'\n'),
                _ => None,
            };
            if let Some(decoded) = decoded {
                result.push(decoded);
                bytes = tail;
                continue;
            }
        }
        result.push(first);
        bytes = rest;
    }
    result
}

pub(super) fn include_error(path: &Path, error: impl std::fmt::Display) -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        format!(
            "cannot verify retained nginx include {}: {error}",
            path.display()
        ),
    )
}
