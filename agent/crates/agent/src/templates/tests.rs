use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

use super::*;

const DOMAIN: &str = "example.com";
const TRUSTED_DOMAINS: &[(&str, &str)] = &[
    ("LPANEL_ADMIN_DOMAIN", "admin.example.net"),
    ("LPANEL_PANEL_DOMAIN", "panel.example.net"),
    ("LPANEL_MAIL_HOST", "mail.example.net"),
    ("LPANEL_LANDING_DOMAIN", "example.net"),
    ("LPANEL_ACCOUNT_PORTAL_DOMAIN", "account.example.net"),
];

struct Fixture {
    root: tempfile::TempDir,
    fs: FsRoot,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/php/8.3/fpm")).unwrap();
        fs::write(
            root.path().join("etc/passwd"),
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        )
        .unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        Self { root, fs }
    }

    fn config(&self, domain: &str, aliases: &[&str]) -> Result<SiteTemplates<'_>, ResponseError> {
        self.validate("alice", domain, aliases, "8.3")
    }

    fn validate<'a>(
        &'a self,
        user: &'a str,
        domain: &str,
        aliases: &[&str],
        php: &'a str,
    ) -> Result<SiteTemplates<'a>, ResponseError> {
        let aliases: Vec<_> = aliases.iter().map(|alias| (*alias).to_owned()).collect();
        SiteTemplates::with_system_domains(&self.fs, user, domain, &aliases, php, |key| {
            TRUSTED_DOMAINS
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, domain)| (*domain).to_owned())
                .ok_or(env::VarError::NotPresent)
        })
    }

    fn certificate_file(&self, name: &str, mode: u32) -> PathBuf {
        let directory = self.root.path().join("etc/lpanel/ssl/example.com");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(name);
        fs::write(&path, "certificate fixture\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn certificate(&self) {
        self.certificate_file("fullchain.pem", 0o644);
        self.certificate_file("privkey.pem", 0o600);
    }
}

#[test]
fn nginx_http_only() {
    let fixture = Fixture::new();
    let vhost = fixture
        .config(DOMAIN, &[])
        .unwrap()
        .render_vhost(false)
        .unwrap();
    assert_eq!(
        vhost.path,
        Path::new("/etc/nginx/lpanel/sites/example.com.conf")
    );
    assert!(vhost.contents.as_bytes().starts_with(MANAGED_MARKER));
    insta::assert_snapshot!(vhost.contents);
}

#[test]
fn nginx_with_https() {
    let fixture = Fixture::new();
    fixture.certificate();
    let vhost = fixture
        .config("EXAMPLE.COM", &[])
        .unwrap()
        .render_vhost(false)
        .unwrap();
    insta::assert_snapshot!(vhost.contents);
}

#[test]
fn nginx_with_aliases() {
    let fixture = Fixture::new();
    let vhost = fixture
        .config(DOMAIN, &["WWW.EXAMPLE.COM", "Bücher.example"])
        .unwrap()
        .render_vhost(false)
        .unwrap();
    insta::assert_snapshot!(vhost.contents);
}

#[test]
fn nginx_suspended() {
    let fixture = Fixture::new();
    fixture.certificate();
    let vhost = fixture
        .config(DOMAIN, &["www.example.com"])
        .unwrap()
        .render_vhost(true)
        .unwrap();
    assert_eq!(
        vhost.path,
        Path::new("/etc/nginx/lpanel/sites/example.com.conf")
    );
    insta::assert_snapshot!(vhost.contents);
}

#[test]
fn php_fpm_pool() {
    let fixture = Fixture::new();
    let pool = fixture.config(DOMAIN, &[]).unwrap().render_pool().unwrap();
    assert_eq!(
        pool.path,
        Path::new("/etc/php/8.3/fpm/pool.d/lp-alice.conf")
    );
    assert!(pool.contents.starts_with("; managed-by: lpanel\n"));
    insta::assert_snapshot!(pool.contents);
}

#[test]
fn rejects_nginx_metacharacters_and_whitespace_before_rendering() {
    let fixture = Fixture::new();
    for character in [';', '{', '}', '\'', '"', ' ', '\t', '\r', '\n', '\u{a0}'] {
        let name = format!("exam{character}ple.com");
        for result in [fixture.config(&name, &[]), fixture.config(DOMAIN, &[&name])] {
            assert!(
                matches!(
                    result,
                    Err(ResponseError {
                        code: ErrorCode::Validation,
                        ..
                    })
                ),
                "accepted {name:?}"
            );
        }
    }
}

#[test]
fn rejects_reserved_domains_accounts_and_php_versions_before_rendering() {
    let fixture = Fixture::new();
    for result in [
        fixture.config("admin.example.net", &[]),
        fixture.config(DOMAIN, &["www.example.net"]),
        fixture.validate("root", DOMAIN, &[], "8.3"),
        fixture.validate("daemon", DOMAIN, &[], "8.3"),
        fixture.validate("alice", DOMAIN, &[], "8.3/../8.3"),
        fixture.validate("alice", DOMAIN, &[], "8.4"),
    ] {
        assert!(matches!(
            result,
            Err(ResponseError {
                code: ErrorCode::Validation,
                ..
            })
        ));
    }
}

#[test]
fn https_requires_two_nonempty_trusted_files() {
    let fixture = Fixture::new();
    let config = fixture.config(DOMAIN, &[]).unwrap();
    let certificate = fixture.certificate_file("fullchain.pem", 0o644);
    let vhost = config.render_vhost(false).unwrap();
    assert!(!vhost.contents.contains("listen 443"));

    let key = fixture.certificate_file("privkey.pem", 0o600);
    fs::write(&key, "").unwrap();
    assert_eq!(config.render_vhost(false).unwrap().contents, vhost.contents);

    fixture.certificate_file("privkey.pem", 0o644);
    assert!(config.render_vhost(false).is_err());
    fs::remove_file(&key).unwrap();
    symlink(&certificate, &key).unwrap();
    assert!(config.render_vhost(false).is_err());
}

#[test]
fn maximum_length_domains_fit_config_and_log_filenames() {
    let fixture = Fixture::new();
    let domain = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let vhost = fixture
        .config(&domain, &[])
        .unwrap()
        .render_vhost(false)
        .unwrap();
    let filename = vhost.path.file_name().unwrap().to_str().unwrap();
    assert!(filename.len() <= NAME_MAX);
    let stem = filename.strip_suffix(".conf").unwrap();
    assert!(stem.len() + ACCESS_LOG_SUFFIX.len() <= NAME_MAX);
    assert!(
        vhost
            .contents
            .contains(&format!("/var/log/nginx/domains/{stem}.access.log;"))
    );
    assert!(
        vhost
            .contents
            .contains(&format!("/var/log/nginx/domains/{stem}.error.log;"))
    );
    assert!(vhost.contents.contains(&format!("server_name {domain};")));
    assert!(
        vhost
            .contents
            .contains(&format!("root /home/alice/web/{domain}/public_html;"))
    );
}

#[test]
fn quota_vhost_uses_the_reserved_address_and_account_log() {
    let fixture = Fixture::new();
    fixture.certificate();
    let quota = VhostQuota {
        uid: 2142,
        dedicated_ip: Some("2001:db8::123".parse().unwrap()),
    };
    let aliases = ["www.example.com".to_owned()];
    let pointers = ["parked.example.com".to_owned()];
    let attachments = || SiteAttachments {
        aliases: &aliases,
        pointers: &pointers,
    };
    let vhost = render_vhost_for_quota(&fixture.fs, "alice", DOMAIN, attachments(), false, quota)
        .unwrap()
        .contents;
    assert!(vhost.contains("listen [2001:db8::123]:80;"));
    assert!(vhost.contains("listen [2001:db8::123]:443 ssl http2;"));
    assert!(!vhost.contains("listen 80;"));
    assert!(!vhost.contains("listen [::]:443"));
    assert!(vhost.contains("^(?:example[.]com|www[.]example[.]com)$"));
    assert!(vhost.contains(".lpanel-quota-2142.log lpanel_quota_"));
    assert!(vhost.contains(" if=$lpanel_log_bandwidth;"));
    assert!(vhost.contains("set $lpanel_log_bandwidth 0;"));
    assert!(vhost.contains("'$msec $body_bytes_sent'"));
    assert!(
        vhost
            .contains("set $lpanel_bandwidth_file /etc/nginx/lpanel/sites/.lpanel-bandwidth-2142;")
    );
    assert!(vhost.contains(r#"if ($uri !~ "^/[.]well-known/acme-challenge/")"#));

    assert!(vhost.contains("limit_rate $lpanel_bandwidth_rate;"));
    assert!(vhost.contains("limit_rate_after 1m;"));
    assert!(vhost.contains("set $lpanel_bandwidth_rate 0;"));
    assert!(vhost.contains("if (-f /etc/nginx/lpanel/sites/.lpanel-bandwidth-rate-2142) {"));
    assert!(vhost.contains("set $lpanel_bandwidth_rate 256k;"));
    assert!(vhost.contains("fastcgi_ignore_headers X-Accel-Limit-Rate;"));
    assert!(vhost.contains("proxy_ignore_headers X-Accel-Limit-Rate;"));
    let (_, parked) = vhost.split_once("# lpanel-domain-pointers").unwrap();
    assert!(parked.contains("listen [2001:db8::123]:443 ssl http2;"));
    assert!(parked.contains("server_name parked.example.com;"));
    assert!(parked.contains("^(?:parked[.]example[.]com)$"));
    assert!(parked.contains("limit_rate $lpanel_bandwidth_rate;"));
    assert!(parked.contains("return 301 https://example.com$request_uri;"));

    let suspended =
        render_vhost_for_quota(&fixture.fs, "alice", DOMAIN, attachments(), true, quota)
            .unwrap()
            .contents;
    assert!(suspended.contains("listen [2001:db8::123]:443 ssl http2;"));
    assert!(suspended.contains("This site is suspended."));
    assert!(!suspended.contains("Monthly bandwidth quota reached."));
}
