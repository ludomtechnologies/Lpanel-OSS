use std::{
    env,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::LazyLock,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use minijinja::{Environment, UndefinedBehavior, context};
use ring::digest::{SHA256, digest};

use crate::{
    fs_root::FsRoot,
    modsecurity,
    site::{
        hosting_tools::{self, Rules},
        waf,
    },
    system_info::PHP_ROOT,
};

pub(crate) const MANAGED_MARKER: &[u8] = b"# managed-by: lpanel\n";
pub(crate) const SUSPENDED_MARKER: &str = "# lpanel-suspended";
pub(crate) const POOL_MARKER: &[u8] = b"; managed-by: lpanel\n";
pub(crate) const SITES_DIR: &str = "/etc/nginx/lpanel/sites";
pub(crate) const TLS_CERT_FILE: &str = "fullchain.pem";
pub(crate) const TLS_KEY_FILE: &str = "privkey.pem";
const ACCESS_LOG_SUFFIX: &str = ".access.log";
const NAME_MAX: usize = 255;

pub(crate) fn vhost_owned_by(header: &[u8], user: &str) -> bool {
    header
        .strip_prefix(MANAGED_MARKER)
        .unwrap_or(header)
        .strip_prefix(b"# lpanel-account: ")
        .and_then(|line| line.strip_prefix(user.as_bytes()))
        .is_some_and(|end| end.starts_with(b"\n"))
}

const NGINX_SITE: &str = include_str!("../templates/nginx-site.conf.j2");
const NGINX_SUSPENDED: &str = include_str!("../templates/nginx-suspended.conf.j2");
const PHP_POOL: &str = include_str!("../templates/php-pool.conf.j2");
static TEMPLATES: LazyLock<Result<Environment<'static>, minijinja::Error>> = LazyLock::new(|| {
    let mut env = Environment::empty();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_trim_blocks(true);
    env.set_keep_trailing_newline(true);
    env.add_template("site", NGINX_SITE)?;
    env.add_template("suspended", NGINX_SUSPENDED)?;
    env.add_template("pool", PHP_POOL)?;
    Ok(env)
});

#[cfg(test)]
mod tests;

pub struct RenderedConfig {
    pub path: PathBuf,
    pub contents: String,
}

/// Validated data for a hosted vhost and its account's PHP-FPM pool.
pub struct SiteTemplates<'a> {
    fs: &'a FsRoot,
    user: &'a str,
    php: &'a str,
    domain: String,
    aliases: Vec<String>,
}

impl<'a> SiteTemplates<'a> {
    pub fn new(
        fs: &'a FsRoot,
        user: &'a str,
        domain: &str,
        aliases: &[String],
        php: &'a str,
    ) -> Result<Self, ResponseError> {
        Self::with_system_domains(fs, user, domain, aliases, php, |name| env::var(name))
    }

    pub(crate) fn with_system_domains(
        fs: &'a FsRoot,
        user: &'a str,
        domain: &str,
        aliases: &[String],
        php: &'a str,
        read_env: impl Fn(&str) -> Result<String, env::VarError>,
    ) -> Result<Self, ResponseError> {
        validate::username_at(user, &fs.system_path("/etc/passwd"))?;
        let (domain, aliases) =
            validate::DomainValidator::new(read_env).site_names(domain, aliases)?;
        validate::php_version_at(php, &fs.system_path(PHP_ROOT))?;
        Ok(Self {
            fs,
            user,
            php,
            domain,
            aliases,
        })
    }

    pub fn render_vhost(&self, suspended: bool) -> Result<RenderedConfig, ResponseError> {
        render_vhost(self.fs, self.user, &self.domain, &self.aliases, suspended)
    }

    pub(crate) fn render_active_vhost(&self, root: &str) -> Result<RenderedConfig, ResponseError> {
        render_vhost_with_root(
            self.fs,
            self.user,
            &self.domain,
            &self.aliases,
            false,
            hosted_tls(self.fs, &self.domain)?,
            root,
        )
    }

    pub fn render_pool(&self) -> Result<RenderedConfig, ResponseError> {
        render_php_pool(self.user, self.php)
    }

    pub(crate) fn domain(&self) -> &str {
        &self.domain
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.domain.as_str()).chain(self.aliases.iter().map(String::as_str))
    }
}

// Callers supply names already validated by the protocol or SiteTemplates.
pub(crate) fn render_vhost(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    aliases: &[String],
    suspended: bool,
) -> Result<RenderedConfig, ResponseError> {
    render_vhost_with_tls(
        fs,
        user,
        domain,
        aliases,
        suspended,
        hosted_tls(fs, domain)?,
    )
}

fn hosted_tls(fs: &FsRoot, domain: &str) -> Result<bool, ResponseError> {
    has_tls(fs, &certificate_dir(domain)).map_err(|error| {
        ResponseError::new(
            ErrorCode::Internal,
            format!("cannot inspect hosted TLS files: {error}"),
        )
    })
}

pub(crate) fn render_vhost_with_tls(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    aliases: &[String],
    suspended: bool,
    has_tls: bool,
) -> Result<RenderedConfig, ResponseError> {
    let root = hosted_docroot(fs, user, domain, suspended)?;
    render_vhost_with_root(fs, user, domain, aliases, suspended, has_tls, &root)
}

#[derive(Default)]
pub(crate) struct VhostRules<'a> {
    pub tools: Option<&'a Rules>,
    pub waf: Option<&'a validate::waf::Policy>,
    pub waf_enabled: bool,
}

pub(crate) fn render_vhost_with_saved_rules(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    aliases: &[String],
    suspended: bool,
    rules: VhostRules<'_>,
) -> Result<RenderedConfig, ResponseError> {
    let root = hosted_docroot(fs, user, domain, suspended)?;
    let tls = hosted_tls(fs, domain)?;
    let rules = VhostRules {
        waf_enabled: modsecurity::enabled(fs)?,
        ..rules
    };
    render_vhost_with_root_and_rules(user, domain, aliases, suspended, tls, &root, rules)
}

fn hosted_docroot(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    suspended: bool,
) -> Result<String, ResponseError> {
    if suspended {
        Ok(docroot(user, domain))
    } else {
        crate::appinstall::docroot(fs, user, domain)
    }
}

pub(crate) fn render_vhost_with_root(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    aliases: &[String],
    suspended: bool,
    has_tls: bool,
    root: &str,
) -> Result<RenderedConfig, ResponseError> {
    let rules = (!suspended)
        .then(|| hosting_tools::read(fs, user, domain))
        .transpose()?;
    let policy = if suspended {
        None
    } else {
        waf::read_policy(fs, user, domain)?
    };
    render_vhost_with_root_and_rules(
        user,
        domain,
        aliases,
        suspended,
        has_tls,
        root,
        VhostRules {
            tools: rules.as_ref(),
            waf: policy.as_ref(),
            waf_enabled: modsecurity::enabled(fs)?,
        },
    )
}

pub(crate) fn render_vhost_with_root_and_rules(
    user: &str,
    domain: &str,
    aliases: &[String],
    suspended: bool,
    has_tls: bool,
    root: &str,
    rules: VhostRules<'_>,
) -> Result<RenderedConfig, ResponseError> {
    let log_stem = file_stem(domain, ACCESS_LOG_SUFFIX);
    let policy = rules.waf.filter(|_| !suspended);
    let active_policy = policy.filter(|policy| policy.mode != validate::waf::Mode::Off);
    let (waf_include, waf_acme) = match active_policy {
        Some(policy) => {
            let (server, acme) = waf::nginx_includes(user, domain, policy);
            (Some(server), Some(acme))
        }
        None => (
            (rules.waf_enabled || policy.is_some()).then(|| waf::OFF_INCLUDE.to_owned()),
            None,
        ),
    };
    let context = context! {
        user => user,
        suspended => suspended.then_some(SUSPENDED_MARKER),
        domain => domain,
        aliases => aliases,
        tls_dir => has_tls.then(|| certificate_dir(domain).display().to_string()),
        docroot => root,
        // The recipe's public entrypoint is preserved across vhost renders.
        front_controller => root.ends_with("/public"),
        socket => php_socket(user),
        tools => rules.tools.filter(|_| !suspended).and_then(|rules| hosting_tools::nginx_rules(user, domain, rules)),
        waf_policy => policy.map(serde_json::to_string).transpose().map_err(|error| {
            ResponseError::new(ErrorCode::Internal, format!("cannot render WAF policy: {error}"))
        })?,
        waf_include => waf_include,
        waf_acme => waf_acme,
        waf_active => active_policy.is_some(),
        hosted_apps_include => crate::hosted_runtime::proxy_include(user, domain),
        access_log => format!("/var/log/nginx/domains/{log_stem}{ACCESS_LOG_SUFFIX}"),
        error_log => format!("/var/log/nginx/domains/{log_stem}.error.log"),
    };
    let name = if suspended { "suspended" } else { "site" };
    let contents = template_environment()?
        .get_template(name)
        .and_then(|template| template.render(context))
        .map_err(render_error)?;
    Ok(RenderedConfig {
        path: vhost_path(domain),
        contents,
    })
}

pub(crate) fn render_php_pool(user: &str, php: &str) -> Result<RenderedConfig, ResponseError> {
    let context = context! {
        user => user,
        home => format!("/home/{user}"),
        socket => php_socket(user),
    };
    let contents = template_environment()?
        .get_template("pool")
        .and_then(|template| template.render(context))
        .map_err(render_error)?;
    Ok(RenderedConfig {
        path: pool_path(user, php),
        contents,
    })
}

fn php_socket(user: &str) -> String {
    format!("/run/php/lp-{user}.sock")
}

pub(crate) fn has_tls(fs: &FsRoot, directory: &Path) -> io::Result<bool> {
    for (name, forbidden_mode) in [(TLS_CERT_FILE, 0o022), (TLS_KEY_FILE, 0o077)] {
        match fs.open_trusted_file(&directory.join(name), forbidden_mode) {
            Ok(file) if file.metadata()?.len() > 0 => (),
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

pub(crate) fn certificate_dir(domain: &str) -> PathBuf {
    Path::new("/etc/lpanel/ssl").join(domain)
}

pub(crate) fn docroot(user: &str, domain: &str) -> String {
    format!("/home/{user}/web/{domain}/public_html")
}

pub(crate) fn vhost_path(domain: &str) -> PathBuf {
    Path::new(SITES_DIR).join(format!("{}.conf", file_stem(domain, ".conf")))
}

pub(crate) fn pool_path(user: &str, php: &str) -> PathBuf {
    pool_directory(php).join(format!("lp-{user}.conf"))
}

pub(crate) fn pool_directory(php: &str) -> PathBuf {
    Path::new(PHP_ROOT).join(php).join("fpm/pool.d")
}

fn template_environment() -> Result<&'static Environment<'static>, ResponseError> {
    TEMPLATES.as_ref().map_err(render_error)
}

fn render_error(error: impl std::fmt::Display) -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        format!("cannot render template: {error}"),
    )
}

fn file_stem(domain: &str, suffix: &str) -> String {
    if domain.len() + suffix.len() <= NAME_MAX {
        domain.to_owned()
    } else {
        // A DNS name always contains a dot, so these names cannot collide with
        // the unshortened ones. Keep the full name in server_name and docroot.
        format!(
            "sha256-{}",
            HEXLOWER.encode(digest(&SHA256, domain.as_bytes()).as_ref())
        )
    }
}
