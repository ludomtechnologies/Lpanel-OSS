use std::{
    env, io,
    io::{BufRead, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{hosting_tools, images},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{
    active_app_site, add_nginx_apply, agent_owner, append_create_marker, config_error, conflict,
    fs_error, test_nginx,
};
use crate::{
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn, stop_transient_unit},
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    php_versions::image_package,
    templates::{self, VhostRules, vhost_owned_by, vhost_path},
};

mod worker;
pub use worker::run as run_worker;

pub(crate) const WEBP_MARKER: &str = "# lpanel-image-webp: on";
pub(crate) const VARIANT_HANDLER: &str = "/etc/nginx/lpanel/image-variant.php";
const WORKER_RUNTIME: u64 = 80;
const SCAN_STATE: &str = "/var/lib/lpanel-agent/image-scans";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    offset: u32,
    dry_run: bool,
    webp: bool,
    owner: u32,
    cursor: Vec<worker::Frame>,
}

pub(crate) fn webp_enabled(fs: &FsRoot, user: &str, domain: &str) -> Result<bool, ResponseError> {
    let live = vhost_path(domain);
    for path in [&live, &live.with_extension("off")] {
        let file = match fs.open_trusted_file(path, 0o022) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(fs_error(error)),
        };
        let mut lines = BufReader::new(file).take(192 * 1024);
        if !vhost_owned_by(lines.get_mut().fill_buf().map_err(fs_error)?, user) {
            return Ok(false);
        }
        let mut line = String::new();
        for _ in 0..6 {
            line.clear();
            if lines.read_line(&mut line).map_err(fs_error)? == 0 || !line.starts_with('#') {
                break;
            }
            if line.trim_end() == WEBP_MARKER {
                return Ok(true);
            }
            if line.trim_end() == templates::SUSPENDED_MARKER && path == &live {
                break;
            }
        }
        if path == &live && line.trim_end() != templates::SUSPENDED_MARKER {
            return Ok(false);
        }
    }
    Ok(false)
}

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Status,
    Optimize,
    Webp,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    action: Action,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, action, deadline, |key| env::var(key)).await
}

pub(super) async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    action: Action,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let (mut selector, optimize, webp) = match action {
        Action::Status => (hosting_tools::params(params)?, None, None),
        Action::Optimize => {
            let request: images::Optimize = hosting_tools::params(params)?;
            images::validate_owner(request.account_uid)?;
            (request.selector(), Some(request), None)
        }
        Action::Webp => {
            let request: images::Webp = hosting_tools::params(params)?;
            images::validate_owner(request.account_uid)?;
            (request.selector(), None, Some(request))
        }
    };
    selector.validate(&ops.fs.system_path("/etc/passwd"), read_env)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        let fs = &ops.fs;
        let user = &selector.user;
        let domain = &selector.domain;
        if let Some(request) = optimize {
            return optimize_site(&ops, user, domain, request, deadline).await;
        }
        if let Some(request) = webp {
            set_webp(
                &ops,
                user,
                domain,
                request.enabled,
                request.account_uid,
                deadline,
            )
            .await?;
            Ok(json!({
                "available": image_package::available(fs),
                "webp_enabled": request.enabled,
            }))
        } else {
            let _config = fs.lock_configuration_for_read().map_err(fs_error)?;
            let (site, _) = super::read_app_site(fs, user, domain, true)?;
            Ok(json!({
                "available": image_package::available(fs),
                "webp_enabled": webp_enabled(fs, user, domain)?,
                "account_uid": site.owner.uid,
            }))
        }
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

async fn set_webp(
    ops: &Operations,
    user: &str,
    domain: &str,
    enabled: bool,
    account_uid: u32,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    if crate::appinstall::wordpress_copy_gate_pending(fs, user)? {
        return Err(conflict("A WordPress copy or recovery is pending."));
    }
    let (site, vhost) = active_app_site(fs, user, domain)?;
    require_account(site.owner.uid, account_uid)?;
    if !enabled && !webp_enabled(fs, user, domain)? {
        return Ok(());
    }
    let rules = super::hosting_tools::read(fs, user, domain)?;
    let waf = super::waf::read_policy(fs, user, domain)?;
    let mut rendered = templates::render_vhost_with_saved_rules(
        fs,
        user,
        domain,
        vhost.attachments(),
        false,
        VhostRules {
            tools: Some(&rules),
            waf: waf.as_ref(),
            webp: Some(enabled),
            ..Default::default()
        },
    )?;
    crate::traffic::preserve_logging(
        fs,
        &mut rendered.contents,
        domain,
        vhost.traffic_id.as_deref(),
    )?;
    append_create_marker(&mut rendered.contents, vhost.create_request.as_deref());
    let mut txn = ConfigTxn::new(fs.clone());
    let mut pool_update = None;
    if enabled {
        txn.stage(
            VARIANT_HANDLER,
            include_bytes!("images/variant.php").as_slice(),
            0o644,
            agent_owner(),
        )
        .map_err(fs_error)?;
        let pool = super::account_pool(fs, user)?.ok_or_else(super::php_pool_required)?;
        if pool.disabled() {
            return Err(super::php_pool_required());
        }
        if let Some(contents) = allow_variant_handler(fs, &pool.path)? {
            txn.stage(&pool.path, contents, 0o644, agent_owner())
                .map_err(fs_error)?;
            pool_update = Some(pool);
        }
    }
    txn.stage(&vhost.path, rendered.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    txn.require_active_services();
    if let Some(pool) = pool_update {
        super::add_php_apply(
            &mut txn,
            &pool.path,
            &pool.version,
            super::PoolChanges::Reload,
        )?;
    } else {
        txn.site_tools_update();
    }
    test_nginx(&mut txn);
    add_nginx_apply(&mut txn, &vhost.path, "reload")?;
    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

fn allow_variant_handler(fs: &FsRoot, pool: &Path) -> Result<Option<String>, ResponseError> {
    const BASEDIR: &str = "php_admin_value[open_basedir] = ";
    let mut contents = String::new();
    fs.open_trusted_file(pool, 0o022)
        .map_err(fs_error)?
        .take(64 * 1024 + 1)
        .read_to_string(&mut contents)
        .map_err(fs_error)?;
    let mut entries = contents
        .lines()
        .filter_map(|line| line.strip_prefix(BASEDIR));
    let paths = entries
        .next()
        .filter(|_| entries.next().is_none() && contents.len() <= 64 * 1024)
        .ok_or_else(|| conflict("The managed PHP-FPM pool has no supported open_basedir."))?;
    if paths.split(':').any(|path| path == VARIANT_HANDLER) {
        return Ok(None);
    }
    Ok(Some(contents.replacen(
        &format!("{BASEDIR}{paths}"),
        &format!("{BASEDIR}{paths}:{VARIANT_HANDLER}"),
        1,
    )))
}

async fn optimize_site(
    ops: &Operations,
    user: &str,
    domain: &str,
    request: images::Optimize,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    if !image_package::available(fs) {
        return Err(conflict(
            "The administrator must install the image optimization tools first.",
        ));
    }
    let (_account, _site) = crate::appinstall::lock_site_for_image_job(fs, user, domain)?;
    let config = fs.lock_configuration_for_read().map_err(fs_error)?;
    let (site, _) = active_app_site(fs, user, domain)?;
    require_account(site.owner.uid, request.account_uid)?;
    if crate::appinstall::wordpress_copy_gate_pending(fs, user)? {
        return Err(conflict("A WordPress copy or recovery is pending."));
    }
    let root = crate::appinstall::docroot(fs, user, domain)?;
    let relative = Path::new(&root)
        .strip_prefix(format!("/home/{user}/web/{domain}"))
        .map_err(|_| conflict("Invalid managed document root."))?;
    let directory = site.app_directory(fs, "/", relative).map_err(fs_error)?;
    let identity = directory.metadata().map_err(fs_error)?;
    let home = site.app_home(fs).map_err(fs_error)?;
    drop(config);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining < Duration::from_secs(WORKER_RUNTIME + 5) {
        return Err(timed_out());
    }
    let key = super::page_cache::cache_id(user, domain);
    let unit = format!("lpanel-images-{key}");
    let state = Path::new(SCAN_STATE).join(format!("{key}.json"));
    let cursor = if request.offset == 0 {
        Vec::new()
    } else {
        let expired = || conflict("This image scan expired. Start a new scan.");
        let file = fs.open_trusted_file(&state, 0o077).map_err(|_| expired())?;
        let mut bytes = Vec::new();
        file.take(worker::CURSOR_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(fs_error)?;
        let scan: Scan = serde_json::from_slice(&bytes).map_err(|_| expired())?;
        if bytes.len() > worker::CURSOR_LIMIT
            || scan.offset != request.offset
            || scan.owner != site.owner.uid
            || scan.dry_run != request.dry_run
            || scan.webp != request.webp
            || !worker::Frame::valid(&scan.cursor)
        {
            return Err(expired());
        }
        serde_json::to_vec(&scan.cursor).map_err(|error| fs_error(error.into()))?
    };
    let command = Command::new(
        "/usr/bin/systemd-run",
        Duration::from_secs(WORKER_RUNTIME + 5),
    )
    .clear_environment()
    .args([
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        "--quiet".into(),
        "--no-ask-password".into(),
        "--service-type=exec".into(),
        format!("--unit={unit}").into(),
        format!("--uid={}", site.owner.uid).into(),
        format!("--gid={}", site.owner.gid).into(),
        "--property=NoNewPrivileges=yes".into(),
        "--property=PrivateNetwork=yes".into(),
        "--property=PrivateTmp=yes".into(),
        "--property=PrivateDevices=yes".into(),
        "--property=ProtectSystem=strict".into(),
        format!("--property=ReadWritePaths={}", home.display()).into(),
        "--property=RestrictAddressFamilies=AF_UNIX".into(),
        "--property=CPUQuota=50%".into(),
        "--property=MemoryMax=256M".into(),
        "--property=MemorySwapMax=0".into(),
        "--property=TasksMax=12".into(),
        "--property=OOMPolicy=continue".into(),
        "--property=LimitFSIZE=33554432".into(),
        format!("--property=RuntimeMaxSec={WORKER_RUNTIME}s").into(),
        "--property=TimeoutStopSec=3s".into(),
        "--".into(),
        "/opt/lpanel/current/bin/lpanel-agent".into(),
        "image-worker".into(),
        home.into_os_string(),
        domain.into(),
        relative.as_os_str().to_owned(),
        identity.dev().to_string().into(),
        identity.ino().to_string().into(),
        request.dry_run.to_string().into(),
        request.webp.to_string().into(),
    ])
    .input(Zeroizing::new(cursor))
    .stdout_limit(worker::CURSOR_LIMIT);
    let result = ops.runner.run(&command).await;
    stop_transient_unit(
        ops.runner.as_ref(),
        &unit,
        Instant::now() + Duration::from_secs(8),
    )
    .await
    .map_err(config_error)?;
    let output =
        result.map_err(|error| crate::operations::command_error("/usr/bin/systemd-run", error))?;
    if !output.status.success() {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Image optimization did not finish. Check available disk space and the account's image backup folder before retrying.",
        ));
    }
    let worker::Batch {
        mut summary,
        cursor,
    } = serde_json::from_slice(&output.stdout)
        .map_err(|_| conflict("The optimizer returned an invalid result."))?;
    summary.next_offset = None;
    if !cursor.is_empty() {
        if !worker::Frame::valid(&cursor) {
            return Err(conflict("The optimizer returned an invalid continuation."));
        }
        let mut token = [0; 4];
        SystemRandom::new()
            .fill(&mut token)
            .map_err(|_| fs_error(io::Error::other("Could not create image continuation.")))?;
        let offset = u32::from_ne_bytes(token).max(1);
        let scan = Scan {
            offset,
            dry_run: request.dry_run,
            webp: request.webp,
            owner: site.owner.uid,
            cursor,
        };
        let bytes = serde_json::to_vec(&scan).map_err(|error| fs_error(error.into()))?;
        fs.durable_protected_directory(Path::new(SCAN_STATE))
            .map_err(fs_error)?;
        fs.write_atomic(&state, &bytes, 0o600, agent_owner())
            .map_err(fs_error)?;
        summary.next_offset = Some(offset);
    } else {
        match fs.remove_file(&state) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(json!(summary))
}

fn require_account(actual: u32, expected: u32) -> Result<(), ResponseError> {
    if actual != expected {
        return Err(ResponseError::new(ErrorCode::NotFound, "Site not found."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates::SiteAttachments;

    #[test]
    fn webp_variant_negotiation_is_site_scoped_and_behind_existing_guards() {
        let fixture = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(fixture.path()).unwrap();
        std::fs::create_dir_all(fixture.path().join("etc/nginx/lpanel/sites")).unwrap();
        let render = |webp| {
            templates::render_vhost_with_root_and_rules(
                "alice",
                "alice.example.test",
                SiteAttachments::aliases_only(&[]),
                false,
                true,
                "/home/alice/web/alice.example.test/public_html",
                VhostRules {
                    webp: Some(webp),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let config = render(true);
        let text = &config.contents;
        let key = super::super::page_cache::cache_id("alice", "alice.example.test");
        assert!(text.contains(WEBP_MARKER));
        assert!(text.contains(&format!("add_header Vary $lpimg_{key}_vary_header always;")));
        assert!(text.contains("disable_symlinks on;"));
        assert!(text.contains(r#""$1.$2.lpanel-webp-v2""#));
        let hidden = text.find("        deny all;").unwrap();
        let negotiated = text.find("location ~* [.]jpe?g$|[.]png$").unwrap();
        assert!(hidden < negotiated);
        let serve = text.find(&format!("location @lpimg_{key}_serve")).unwrap();
        let source = text
            .find(&format!("location = /_lpimg_{key}_source"))
            .unwrap();
        let entry = &text[negotiated..serve];
        assert!(entry.contains(&format!("set $lpimg_{key}_source $uri;")));
        assert!(entry.contains(&format!(
            "try_files $lpimg_{key}_static $lpimg_{key}_route;"
        )));
        assert!(!entry.contains("error_page"));
        let fallback = text
            .find(&format!("location @lpimg_{key}_original"))
            .unwrap();
        let serving = &text[serve..fallback];
        assert!(serving.contains("satisfy all;"));
        let check = serving
            .find(&format!("auth_request /_lpimg_{key}_source;"))
            .unwrap();
        let variant = serving
            .find(&format!("fastcgi_param SCRIPT_FILENAME {VARIANT_HANDLER};"))
            .unwrap();
        assert!(check < variant);
        assert!(serving.contains(&format!(
            "error_page 404 502 503 504 = @lpimg_{key}_original;"
        )));
        assert!(serving.contains("fastcgi_intercept_errors on;"));
        assert!(!serving.contains("try_files"));
        assert!(!serving.contains("PHP_ADMIN_VALUE"));
        let script = include_str!("images/variant.php");
        let read = script.find("file_get_contents($variant").unwrap();
        let check = script
            .find("hash_equals(substr($record, 0, 64), hash('sha256', $original))")
            .unwrap();
        let send = script.find("echo substr($record, 64)").unwrap();
        assert!(read < check && check < send);
        let probe = &text[source..text.find(&format!("location @lpimg_{key}_denied")).unwrap()];
        assert!(probe.contains("internal;"));
        assert!(probe.contains("open_file_cache off;"));
        assert!(probe.contains(&format!(
            "alias /home/alice/web/alice.example.test/public_html$lpimg_{key}_source;"
        )));
        assert!(probe.contains(&format!("error_page 301 404 =403 @lpimg_{key}_denied;")));
        assert!(!render(false).contents.contains(WEBP_MARKER));
        fs.write_atomic(&config.path, text.as_bytes(), 0o644, agent_owner())
            .unwrap();
        assert!(webp_enabled(&fs, "alice", "alice.example.test").unwrap());
        assert!(!webp_enabled(&fs, "bob", "alice.example.test").unwrap());
    }

    #[test]
    fn stale_webp_uses_the_first_error_redirect_to_serve_the_current_original() {
        let key = format!(
            "lpimg_{}",
            super::super::page_cache::cache_id("alice", "alice.example.test")
        );
        for front_controller in [false, true] {
            let docroot = if front_controller {
                "/home/alice/web/alice.example.test/public_html/public"
            } else {
                "/home/alice/web/alice.example.test/public_html"
            };
            let rendered = templates::render_vhost_with_root_and_rules(
                "alice",
                "alice.example.test",
                SiteAttachments::aliases_only(&[]),
                false,
                true,
                docroot,
                VhostRules {
                    webp: Some(true),
                    ..Default::default()
                },
            )
            .unwrap()
            .contents;

            // The requested JPEG has a candidate with an old source digest.
            // Its nonempty candidate selects these two map branches. The empty
            // file test skips the directory and the last try_files operand jumps
            // to the verifier without consuming an error redirect.
            assert!(rendered.contains(&format!(
                "map ${key}_representation ${key}_static {{\n    \"\" $uri;\n    default \"\";"
            )));
            assert!(rendered.contains(&format!(
                "map ${key}_representation ${key}_route {{\n    \"\" @{key}_original;\n    default @{key}_serve;"
            )));
            let (_, locations) = rendered
                .split_once("location ~* [.]jpe?g$|[.]png$")
                .unwrap();
            let (entry, locations) = locations
                .split_once(&format!("location @{key}_serve {{"))
                .unwrap();
            assert!(entry.contains(&format!("try_files ${key}_static ${key}_route;")));
            assert!(!entry.contains("return "));
            let (verifier, locations) = locations
                .split_once(&format!("location @{key}_original {{"))
                .unwrap();
            assert!(verifier.contains("fastcgi_intercept_errors on;"));
            assert!(verifier.contains(&format!("error_page 404 502 503 504 = @{key}_original;")));
            let (original, _) = locations.split_once('}').unwrap();
            let terminal = if front_controller {
                "/index.php?$query_string"
            } else {
                "=404"
            };
            assert!(original.contains(&format!("try_files $uri {terminal};")));
            assert!(!rendered.contains("recursive_error_pages"));
        }
    }

    #[test]
    fn a_legacy_pool_keeps_its_wordpress_gate_when_webp_is_enabled() {
        let fixture = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(fixture.path()).unwrap();
        let pool = Path::new("/etc/php/8.3/fpm/pool.d/lp-alice.conf");
        std::fs::create_dir_all(fixture.path().join("etc/php/8.3/fpm/pool.d")).unwrap();
        let legacy = concat!(
            "; managed-by: lpanel\n",
            "php_admin_value[open_basedir] = /home/alice:/tmp:/etc/php/gate.php\n",
            "php_admin_value[auto_prepend_file] = /etc/php/gate.php\n",
        );
        fs.write_atomic(pool, legacy.as_bytes(), 0o644, agent_owner())
            .unwrap();
        let updated = allow_variant_handler(&fs, pool).unwrap().unwrap();
        assert_eq!(
            updated,
            legacy.replace(
                "/tmp:/etc/php/gate.php\n",
                &format!("/tmp:/etc/php/gate.php:{VARIANT_HANDLER}\n")
            )
        );
        fs.write_atomic(pool, updated.as_bytes(), 0o644, agent_owner())
            .unwrap();
        assert!(allow_variant_handler(&fs, pool).unwrap().is_none());
    }
}
