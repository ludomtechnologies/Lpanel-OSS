use super::packages::{valid_arch, valid_package_name};
use super::{Output, ResponseError, package_failed, valid_package_version};

const LOG_LIMIT: usize = 512;
const LOG_SEPARATOR: &str = " | ";
pub(super) const SIMULATE_STEP: &str = "Check the APT package plan";

pub(super) fn simulation_error(output: &Output, php_version: Option<&str>) -> ResponseError {
    let Some(php_version) = php_version else {
        return package_failed(SIMULATE_STEP);
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut needs = Vec::new();
    let tail = diagnostic_tail(&stdout, &stderr);
    tracing::warn!(php_version, status = %output.status, apt_diagnostics = %tail, "APT simulation failed");

    for line in stdout.lines().chain(stderr.lines()) {
        if let Some((dependency, _)) = unmet_dependency(line)
            && !needs.contains(&dependency)
        {
            needs.push(dependency);
            if needs.len() == 3 {
                break;
            }
        }
    }
    if !needs.is_empty() {
        return ResponseError::new(
            lpanel_proto::ErrorCode::CommandFailed,
            format!(
                "PHP {php_version} needs {}, which APT could not install from the allowed sources.",
                needs.join(", ")
            ),
        );
    }
    package_failed(SIMULATE_STEP)
}

fn unmet_dependency(line: &str) -> Option<(String, String)> {
    let (requirement, result) = if let Some((_, fields)) = line.split_once("Depends: ") {
        let (requirement, result) = fields.split_once(" but ")?;
        let result = match result {
            "it is not installable" | "it is not going to be installed" => result.to_owned(),
            _ => {
                let (candidate, action) = result.split_once(' ')?;
                if !valid_package_version(candidate)
                    || !matches!(action, "is to be installed" | "is installed")
                {
                    return None;
                }
                result.to_owned()
            }
        };
        (requirement, result)
    } else {
        // APT's newer solver writes a dependency followed by an indented
        // explanation of why none of its candidates could be selected.
        let (_, requirement) = line.split_once(" Depends ")?;
        (requirement, String::new())
    };
    let (name, constraint) = requirement
        .split_once(' ')
        .map_or((requirement, ""), |(name, suffix)| (name, suffix.trim()));
    let (package, arch) = name.split_once(':').unwrap_or((name, ""));
    if name.len() > 100 || !valid_package_name(package) || (!arch.is_empty() && !valid_arch(arch)) {
        return None;
    }
    let dependency = if constraint.is_empty() {
        name.to_owned()
    } else {
        let (operator, version) = constraint
            .strip_prefix('(')?
            .strip_suffix(')')?
            .split_once(' ')?;
        if !matches!(operator, ">=" | ">>" | "=" | "<<" | "<=") || !valid_package_version(version) {
            return None;
        }
        format!("{name} {operator} {version}")
    };
    Some((dependency, result))
}

fn diagnostic_tail(stdout: &str, stderr: &str) -> String {
    let mut lines = Vec::new();
    let mut size = 0;
    for line in stderr.lines().rev().chain(stdout.lines().rev()) {
        // Render only recognized APT text and validated package fields.
        // Other output may include credential-bearing URLs or local paths.
        let safe = match line.trim() {
            "The following packages have unmet dependencies:"
            | "E: Unable to correct problems, you have held broken packages."
            | "E: Unable to satisfy dependencies. Reached two conflicting decisions:"
            | "Error: Unable to satisfy dependencies. Reached two conflicting decisions:" => {
                line.trim().to_owned()
            }
            line => {
                let Some((dependency, result)) = unmet_dependency(line) else {
                    continue;
                };
                if result.is_empty() {
                    format!("Depends: {dependency}")
                } else {
                    format!("Depends: {dependency} but {result}")
                }
            }
        };
        size += safe.len();
        if !lines.is_empty() {
            size += LOG_SEPARATOR.len();
        }
        if size > LOG_LIMIT {
            break;
        }
        lines.push(safe);
    }
    lines.reverse();
    lines.join(LOG_SEPARATOR)
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    const CLASSIC: &str = " php8.4-fpm : Depends: libpcre2-8-0 (>= 10.47) but 10.46-1 is to be installed\n              Depends: php-common (>= 2:103~) but 2:99ubuntu1 is to be installed\n";
    const SOLVER3: &str = "Error: Unable to satisfy dependencies. Reached two conflicting decisions:\n  2. php8.4-fpm:amd64=8.4.28 Depends libpcre2-8-0 (>= 10.47)\n     but none of the choices are installable:\n";

    #[test]
    fn names_unmet_dependencies_from_both_apt_solvers() {
        let output = Output {
            status: std::process::ExitStatus::from_raw(100 << 8),
            stdout: CLASSIC.as_bytes().to_vec(),
            stderr: SOLVER3.as_bytes().to_vec(),
        };
        assert_eq!(
            simulation_error(&output, Some("8.4")).message,
            "PHP 8.4 needs libpcre2-8-0 >= 10.47, php-common >= 2:103~, which APT could not install from the allowed sources."
        );
    }

    #[test]
    fn diagnostic_tail_is_bounded_and_omits_credentials_and_control_bytes() {
        let stdout = CLASSIC.repeat(500);
        let stderr = concat!(
            "Depends: libbar (>= 1.2) but it is not going to be installed\n",
            "Depends: https://user:secret@mirror (>= 1) but it is not installable\n",
            "E: https://user:secret@mirror failed\x1b[31m\n",
        );
        let tail = diagnostic_tail(&stdout, stderr);
        assert!(tail.len() <= LOG_LIMIT);
        assert!(tail.len() > LOG_LIMIT - 100);
        assert!(!tail.contains('\n'));
        assert!(tail.ends_with("Depends: libbar >= 1.2 but it is not going to be installed"));
        assert!(!tail.contains("secret") && !tail.contains('\x1b'));
    }
}
