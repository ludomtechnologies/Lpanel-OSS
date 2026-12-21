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
    account_quota::{self, VhostQuota},
    fs_root::FsRoot,
    modsecurity,
    site::{
        hosting_tools::{self, Rules},
        page_cache, waf,
    },
    system_info::PHP_ROOT,
};

pub(crate) const MANAGED_MARKER: &[u8] = b"# managed-by: lpanel\n";
pub(crate) const SUSPENDED_MARKER: &str = "# lpanel-suspended";
pub(crate) const POINTERS_MARKER: &str = "\n# lpanel-domain-pointers\n";
pub(crate) const POOL_MARKER: &[u8] = b"; managed-by: lpanel\n";
pub(crate) const SITES_DIR: &str = "/etc/nginx/lpanel/sites";
pub(crate) const TLS_CERT_FILE: &str = "fullchain.pem";
pub(crate) const TLS_KEY_FILE: &str = "privkey.pem";
const ACCESS_LOG_SUFFIX: &str = ".access.log";

pub(crate) fn access_log_path(domain: &str) -> String {
    let stem = file_stem(domain, ACCESS_LOG_SUFFIX);
    format!("/var/log/nginx/domains/{stem}{ACCESS_LOG_SUFFIX}")
}

pub(crate) fn legacy_error_log_path(domain: &str) -> String {
    let stem = file_stem(domain, ACCESS_LOG_SUFFIX);
    format!("/var/log/nginx/domains/{stem}.error.log")
}

pub(crate) fn traffic_log_path(domain: &str, id: &str) -> String {
    // The underscore keeps this name distinct from every legacy domain log.
    let suffix = format!(".traffic_{id}{ACCESS_LOG_SUFFIX}");
    // Leave space for numbered and compressed rotations.
    let stem = file_stem(domain, &format!("{suffix}.99.gz"));
    format!("/var/log/nginx/domains/{stem}{suffix}")
}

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
const NGINX_BANDWIDTH: &str = include_str!("../templates/nginx-bandwidth.conf.j2");
const PHP_POOL: &str = include_str!("../templates/php-pool.conf.j2");
static TEMPLATES: LazyLock<Result<Environment<'static>, minijinja::Error>> = LazyLock::new(|| {
    let mut env = Environment::empty();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_trim_blocks(true);
    env.set_keep_trailing_newline(true);
    env.add_template("bandwidth", NGINX_BANDWIDTH)?;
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

#[derive(Clone, Copy, Default)]
pub(crate) struct SiteAttachments<'a> {
    pub aliases: &'a [String],
    pub pointers: &'a [String],
}

impl<'a> SiteAttachments<'a> {
    pub fn aliases_only(aliases: &'a [String]) -> Self {
        Self {
            aliases,
            pointers: &[],
        }
    }

    pub fn names(self) -> impl Iterator<Item = &'a String> + Clone {
        self.aliases.iter().chain(self.pointers)
    }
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
        render_vhost(
            self.fs,
            self.user,
            &self.domain,
            SiteAttachments::aliases_only(&self.aliases),
            suspended,
        )
    }

    pub(crate) fn render_active_vhost(
        &self,
        root: &str,
        tools: Option<&hosting_tools::Rules>,
    ) -> Result<RenderedConfig, ResponseError> {
        render_using_site_policy(
            self.fs,
            self.user,
            &self.domain,
            SiteAttachments::aliases_only(&self.aliases),
            false,
            VhostOptions {
                root,
                has_tls: hosted_tls(self.fs, &self.domain)?,
                rules: VhostRules {
                    tools,
                    ..VhostRules::default()
                },
                quota: account_quota::vhost_quota(self.fs, self.user)?,
                wordpress_gate: None,
                site_copy_gate: None,
            },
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
    attachments: SiteAttachments<'_>,
    suspended: bool,
) -> Result<RenderedConfig, ResponseError> {
    render_vhost_with_tls(
        fs,
        user,
        domain,
        attachments,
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
    attachments: SiteAttachments<'_>,
    suspended: bool,
    has_tls: bool,
) -> Result<RenderedConfig, ResponseError> {
    let root = hosted_docroot(fs, user, domain, suspended)?;
    render_vhost_with_root(fs, user, domain, attachments, suspended, has_tls, &root)
}

#[derive(Default)]
pub(crate) struct VhostRules<'a> {
    pub tools: Option<&'a Rules>,
    pub waf: Option<&'a validate::waf::Policy>,
    pub waf_enabled: bool,
    pub page_cache: Option<&'a page_cache::Policy>,
    pub webp: Option<bool>,
}

pub(crate) fn render_vhost_with_saved_rules(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    rules: VhostRules<'_>,
) -> Result<RenderedConfig, ResponseError> {
    let cache = (!suspended)
        .then(|| page_cache::read(fs, user, domain))
        .transpose()?
        .flatten();
    render_vhost_with_saved_policy(
        fs,
        user,
        domain,
        attachments,
        suspended,
        VhostRules {
            page_cache: cache.as_ref(),
            ..rules
        },
    )
}

pub(crate) fn render_vhost_with_saved_policy(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    rules: VhostRules<'_>,
) -> Result<RenderedConfig, ResponseError> {
    render_vhost_with_saved_state(
        fs,
        user,
        domain,
        attachments,
        suspended,
        VhostRules {
            waf_enabled: modsecurity::enabled(fs)?,
            ..rules
        },
        account_quota::vhost_quota(fs, user)?,
    )
}

pub(crate) fn render_vhost_with_saved_state(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    rules: VhostRules<'_>,
    quota: Option<VhostQuota>,
) -> Result<RenderedConfig, ResponseError> {
    let root = hosted_docroot(fs, user, domain, suspended)?;
    let webp = if suspended {
        false
    } else {
        match rules.webp {
            Some(enabled) => enabled,
            None => crate::site::images::webp_enabled(fs, user, domain)?,
        }
    };
    render_hosted_vhost(
        user,
        domain,
        attachments,
        suspended,
        VhostOptions {
            root: &root,
            has_tls: hosted_tls(fs, domain)?,
            rules: VhostRules {
                webp: Some(webp),
                ..rules
            },
            quota,
            wordpress_gate: None,
            site_copy_gate: None,
        },
    )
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
    attachments: SiteAttachments<'_>,
    suspended: bool,
    has_tls: bool,
    root: &str,
) -> Result<RenderedConfig, ResponseError> {
    render_using_site_policy(
        fs,
        user,
        domain,
        attachments,
        suspended,
        VhostOptions {
            root,
            has_tls,
            rules: VhostRules::default(),
            quota: account_quota::vhost_quota(fs, user)?,
            wordpress_gate: None,
            site_copy_gate: None,
        },
    )
}

pub(crate) fn render_vhost_for_quota(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    quota: VhostQuota,
) -> Result<RenderedConfig, ResponseError> {
    let root = hosted_docroot(fs, user, domain, suspended)?;
    render_using_site_policy(
        fs,
        user,
        domain,
        attachments,
        suspended,
        VhostOptions {
            root: &root,
            has_tls: hosted_tls(fs, domain)?,
            rules: VhostRules::default(),
            quota: Some(quota),
            wordpress_gate: None,
            site_copy_gate: None,
        },
    )
}

fn render_using_site_policy(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    options: VhostOptions<'_>,
) -> Result<RenderedConfig, ResponseError> {
    let tools = (!suspended && options.rules.tools.is_none())
        .then(|| hosting_tools::read(fs, user, domain))
        .transpose()?;
    let policy = if suspended {
        None
    } else {
        waf::read_policy(fs, user, domain)?
    };
    let cache = (!suspended)
        .then(|| page_cache::read(fs, user, domain))
        .transpose()?
        .flatten();
    render_hosted_vhost(
        user,
        domain,
        attachments,
        suspended,
        VhostOptions {
            rules: VhostRules {
                tools: options.rules.tools.or(tools.as_ref()),
                waf: policy.as_ref(),
                page_cache: cache.as_ref(),
                webp: Some(!suspended && crate::site::images::webp_enabled(fs, user, domain)?),
                waf_enabled: modsecurity::enabled(fs)?,
            },
            ..options
        },
    )
}

#[cfg(test)]
pub(crate) fn render_vhost_with_root_and_rules(
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    has_tls: bool,
    root: &str,
    rules: VhostRules<'_>,
) -> Result<RenderedConfig, ResponseError> {
    render_hosted_vhost(
        user,
        domain,
        attachments,
        suspended,
        VhostOptions {
            root,
            has_tls,
            rules,
            quota: None,
            wordpress_gate: None,
            site_copy_gate: None,
        },
    )
}

pub(crate) fn render_wordpress_cutover_vhost(
    fs: &FsRoot,
    site: &crate::fs_root::SiteDocroot,
    attachments: SiteAttachments<'_>,
    root: &str,
    marker: &Path,
    (worker_log, generation): (&Path, &str),
) -> Result<RenderedConfig, ResponseError> {
    let tools = hosting_tools::read(fs, &site.user, &site.domain)?;
    let policy = waf::read_policy(fs, &site.user, &site.domain)?;
    let cache = page_cache::read(fs, &site.user, &site.domain)?
        .map(|policy| page_cache::Policy::new(policy.size_mb, policy.wordpress))
        .transpose()?;
    let rules = VhostRules {
        tools: Some(&tools),
        waf: policy.as_ref(),
        page_cache: cache.as_ref(),
        webp: Some(crate::site::images::webp_enabled(
            fs,
            &site.user,
            &site.domain,
        )?),
        waf_enabled: modsecurity::enabled(fs)?,
    };
    render_hosted_vhost(
        &site.user,
        &site.domain,
        attachments,
        false,
        VhostOptions {
            root,
            has_tls: true,
            rules,
            quota: account_quota::vhost_quota(fs, &site.user)?,
            wordpress_gate: Some((marker, worker_log, generation)),
            site_copy_gate: None,
        },
    )
}

pub(crate) struct SiteCopyGate<'a> {
    pub marker: &'a Path,
    pub log: &'a Path,
    pub token: &'a str,
    pub script: &'a Path,
    pub application: bool,
    pub rules: Option<&'a hosting_tools::Rules>,
}

pub(crate) fn render_site_copy_vhost(
    fs: &FsRoot,
    site: &crate::fs_root::SiteDocroot,
    attachments: SiteAttachments<'_>,
    root: &str,
    gate: SiteCopyGate<'_>,
) -> Result<RenderedConfig, ResponseError> {
    render_using_site_policy(
        fs,
        &site.user,
        &site.domain,
        attachments,
        false,
        VhostOptions {
            root,
            has_tls: hosted_tls(fs, &site.domain)?,
            rules: VhostRules {
                tools: gate.rules,
                ..Default::default()
            },
            quota: account_quota::vhost_quota(fs, &site.user)?,
            wordpress_gate: None,
            site_copy_gate: Some(gate),
        },
    )
}

struct VhostOptions<'a> {
    root: &'a str,
    has_tls: bool,
    rules: VhostRules<'a>,
    quota: Option<VhostQuota>,
    wordpress_gate: Option<(&'a Path, &'a Path, &'a str)>,
    site_copy_gate: Option<SiteCopyGate<'a>>,
}

fn render_hosted_vhost(
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    suspended: bool,
    options: VhostOptions<'_>,
) -> Result<RenderedConfig, ResponseError> {
    let VhostOptions {
        root,
        has_tls,
        rules,
        quota,
        wordpress_gate,
        site_copy_gate,
    } = options;
    let address = quota
        .and_then(|value| value.dedicated_ip)
        .map(account_quota::nginx_address);
    let dedicated_hosts = address.as_ref().map(|_| {
        std::iter::once(domain)
            .chain(attachments.aliases.iter().map(String::as_str))
            .map(|name| name.replace('.', "[.]"))
            .collect::<Vec<_>>()
            .join("|")
    });
    let dedicated_pointers = address
        .as_ref()
        .filter(|_| !attachments.pointers.is_empty())
        .map(|_| {
            attachments
                .pointers
                .iter()
                .map(|name| name.replace('.', "[.]"))
                .collect::<Vec<_>>()
                .join("|")
        });
    let api_proxy_socket =
        env::var("LPANEL_API_PROXY_SOCKET").unwrap_or_else(|_| "/run/lpanel-api/proxy.sock".into());
    if has_tls
        && !suspended
        && (!api_proxy_socket.starts_with('/')
            || api_proxy_socket.len() >= 108
            || !api_proxy_socket
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte)))
    {
        return Err(render_error("invalid API proxy socket for hosted HTTPS"));
    }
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
    let cache = rules.page_cache.filter(|_| !suspended);
    let cache_active = cache.filter(|_| {
        !matches!(env::var("LPANEL_WEB_STACK").as_deref(), Ok("ols"))
            && rules.tools.is_none_or(|tools| tools.protection.is_empty())
    });
    let context = context! {
        webp_marker => (!suspended && rules.webp == Some(true)).then_some(crate::site::images::WEBP_MARKER),
        webp_key => (!suspended && rules.webp == Some(true)).then(|| format!("lpimg_{}", page_cache::cache_id(user, domain))),
        webp_handler => crate::site::images::VARIANT_HANDLER,
        cache_marker => cache.map(page_cache::Policy::marker).transpose()?,
        cache => cache_active.map(|policy| page_cache::nginx_policy(user, domain, policy)),
        user => user,
        suspended => suspended.then_some(SUSPENDED_MARKER),
        domain => domain,
        aliases => attachments.aliases,
        pointers => attachments.pointers,
        tls_dir => has_tls.then(|| certificate_dir(domain).display().to_string()),
        api_proxy_socket => api_proxy_socket,
        webdav_zone => format!("lpanel_webdav_{}", HEXLOWER.encode(digest(&SHA256, domain.as_bytes()).as_ref())),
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
        site_copy_gate => site_copy_gate.as_ref().map(|gate| gate.marker.display().to_string()),
        site_copy_worker_log => site_copy_gate.as_ref().map(|gate| gate.log.display().to_string()),
        site_copy_token => site_copy_gate.as_ref().map(|gate| gate.token),
        site_copy_script => site_copy_gate.as_ref().filter(|gate| gate.application).map(|gate| gate.script.display().to_string()),
        wordpress_gate => wordpress_gate.map(|(path, _, _)| path.display().to_string()),
        wordpress_worker_log => wordpress_gate.map(|(_, path, _)| path.display().to_string()),
        wordpress_generation => wordpress_gate.map(|(_, _, generation)| generation),
        access_log => access_log_path(domain),
        quota_log => quota.map(|value| account_quota::log_path(value.uid).display().to_string()),
        quota_format => format!("lpanel_quota_{}", HEXLOWER.encode(digest(&SHA256, domain.as_bytes()).as_ref())),
        bandwidth_marker => quota.map(|value| account_quota::block_path(value.uid).display().to_string()),
        bandwidth_rate_marker => quota.map(|value| account_quota::throttle_path(value.uid).display().to_string()),
        address => address,
        dedicated_hosts => dedicated_hosts,
        dedicated_pointers => dedicated_pointers,
        error_log => legacy_error_log_path(domain),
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
        webp_handler => crate::site::images::VARIANT_HANDLER,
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
