use std::collections::HashSet;

// WordPress can also change paths at runtime through mu-plugins and drop-ins.
pub(super) const CHECK_LAYOUT: &str = r#"
if (WPMU_PLUGIN_DIR !== WP_CONTENT_DIR . '/mu-plugins'
    || file_exists(ABSPATH . '.maintenance')
    || file_exists(WP_CONTENT_DIR . '/db.php')
    || file_exists(WP_CONTENT_DIR . '/object-cache.php')
    || file_exists(WP_CONTENT_DIR . '/advanced-cache.php')) {
    WP_CLI::error('WordPress copy requires standard content paths without maintenance or cache drop-ins.');
}
echo "LPANEL_COPY_LAYOUT_OK\n";
"#;

// Accept conventional literal settings that the copy regenerates. Reject
// executable customizations and other constants before discarding wp-config.php.
pub(super) fn supported(contents: &str, staging: bool) -> bool {
    let Some(mut contents) = contents.trim_start().strip_prefix("<?php") else {
        return false;
    };
    let mut constants = HashSet::new();
    let mut table_prefix = false;
    let mut absolute_path = false;
    let mut conditional_debug = false;
    loop {
        contents = contents.trim_start();
        if let Some(comment) = contents.strip_prefix("/*") {
            let Some((_, rest)) = comment.split_once("*/") else {
                return false;
            };
            contents = rest;
            continue;
        }
        if contents.starts_with("//") || contents.starts_with('#') && !contents.starts_with("#[") {
            let Some((comment, rest)) = contents.split_once('\n') else {
                return false;
            };
            if comment.contains("?>") {
                return false;
            }
            contents = rest;
            continue;
        }
        if let Some(conditional) = contents.strip_prefix("if") {
            let Some((block, rest)) = conditional.split_once('}') else {
                return false;
            };
            let compact = compact_code(block);
            match compact.as_str() {
                "(!defined('ABSPATH')){define('ABSPATH',__DIR__.'/');" if !absolute_path => {
                    absolute_path = true;
                }
                "(!defined('WP_DEBUG')){define('WP_DEBUG',false);" if !conditional_debug => {
                    conditional_debug = true;
                }
                _ => return false,
            }
            contents = rest;
            continue;
        }
        let Some((line, rest)) = contents.split_once('\n') else {
            return table_prefix && absolute_path && bootstrap(contents);
        };
        if bootstrap(line) {
            return table_prefix && absolute_path && rest.trim().is_empty();
        }
        contents = rest;
        if let Some(prefix) = line.trim().strip_prefix("$table_prefix") {
            let value = prefix
                .trim()
                .strip_prefix('=')
                .and_then(|value| value.trim().strip_suffix(';'));
            if table_prefix || !value.is_some_and(|value| single_quoted(value.trim())) {
                return false;
            }
            table_prefix = true;
            continue;
        }
        let Some((name, value)) = definition(line) else {
            return false;
        };
        if !constants.insert(name) || !regenerated(name, value, staging) {
            return false;
        }
    }
}

fn bootstrap(line: &str) -> bool {
    line.trim_start().starts_with("require_once")
        && compact_code(line) == "require_onceABSPATH.'wp-settings.php';"
}

fn compact_code(code: &str) -> String {
    let mut quoted = false;
    code.chars()
        .filter(|&character| {
            if character == '\'' {
                quoted = !quoted;
            }
            quoted || !character.is_ascii_whitespace()
        })
        .collect()
}

fn definition(line: &str) -> Option<(&str, &str)> {
    let args = line
        .trim()
        .strip_prefix("define")?
        .trim_start()
        .strip_prefix('(')?;
    let args = args
        .trim_end()
        .strip_suffix(';')?
        .trim_end()
        .strip_suffix(')')?;
    let (name, value) = args.split_once(',')?;
    Some((
        name.trim().strip_prefix('\'')?.strip_suffix('\'')?,
        value.trim(),
    ))
}

fn single_quoted(value: &str) -> bool {
    let Some(value) = value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
    else {
        return false;
    };
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\'' => return false,
            b'\\' if bytes.next().is_none() => return false,
            _ => (),
        }
    }
    true
}

fn regenerated(name: &str, value: &str, staging: bool) -> bool {
    match name {
        "DB_NAME" | "DB_USER" | "DB_PASSWORD" | "AUTH_KEY" | "SECURE_AUTH_KEY"
        | "LOGGED_IN_KEY" | "NONCE_KEY" | "AUTH_SALT" | "SECURE_AUTH_SALT" | "LOGGED_IN_SALT"
        | "NONCE_SALT" | "WP_CACHE_KEY_SALT" => single_quoted(value),
        "DB_HOST" => value == "'localhost'",
        "DB_CHARSET" => value == "'utf8mb4'",
        "DB_COLLATE" => value == "''",
        "WP_DEBUG" | "WP_CACHE" => value == "false",
        "FS_METHOD" => value == "'direct'",
        "AUTOMATIC_UPDATER_DISABLED" => value == "true",
        "WP_ENVIRONMENT_TYPE" => staging && value == "'staging'",
        "DISABLE_WP_CRON" => staging && value == "true",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::supported;

    const BOOTSTRAP: &str = "
        if ( ! defined( 'ABSPATH' ) ) {
            define( 'ABSPATH', __DIR__ . '/' );
        }
        require_once ABSPATH . 'wp-settings.php';
    ";

    #[test]
    fn rejects_configuration_that_cannot_be_regenerated() {
        let config = |extra: &str| {
            format!(
                "<?php\n/** wp-config.php */\n$table_prefix = 'wp_';\ndefine('DB_CHARSET', 'utf8mb4');\n{extra}{BOOTSTRAP}"
            )
        };
        assert!(supported(&config(""), false));
        assert!(supported(
            &config("define('AUTH_KEY', 'key, quote: \\'');\n"),
            false
        ));
        assert!(supported(
            &config("define('DISABLE_WP_CRON', true);\n"),
            true
        ));
        for setting in [
            "define('WP_PLUGIN_DIR', '/home/alice/plugins');",
            "define('WP_HOME', 'https://example.com');",
            "define('DISABLE_WP_CRON', true);",
            "define('WP_DEBUG', true);",
            "define('DB_CHARSET', 'latin1');",
            "define('AUTH_KEY', 'one' . 'two');",
            "if (!defined('ABSPATH ')) { define('ABSPATH ', __DIR__ . '/'); }",
            "require 'secrets.php';",
            "// comment ?>",
        ] {
            assert!(
                !supported(&config(&format!("{setting}\n")), false),
                "{setting}"
            );
        }
    }
}
