use std::{env, path::Path, time::Duration};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use ring::digest::{SHA256, digest};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{
    Pending, ScopedCommand, check_deadline, fs_error, inventory, laravel, schedule, state,
    wordpress,
};
use crate::{
    database,
    fs_root::appinstall::{
        Identity, app_root, publish_wordpress_login_plugin, remove_wordpress_login_plugin,
    },
    operations::Operations,
};

const ISSUE: &str = include_str!("../../recipes/wordpress-login-issue.inc");
const PLUGIN: &str = include_str!("../../recipes/wordpress-login.php");
const LARAVEL_ROUTE: &str = r#"
$_ENV['APP_RUNNING_IN_CONSOLE'] = $_SERVER['APP_RUNNING_IN_CONSOLE'] = 'false';
$_SERVER['HTTP_HOST'] = parse_url($argv[1], PHP_URL_HOST);
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/login';
$_SERVER['HTTPS'] = 'on';
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$request = Illuminate\Http\Request::create($argv[1], 'GET');
$app->instance('request', $request);
$app->make(Illuminate\Contracts\Http\Kernel::class)->bootstrap();
try {
    $route = $app['router']->getRoutes()->match($request);
    if (!$route->isFallback && $route->uri() === 'login') {
        echo "LPANEL_LARAVEL_LOGIN_READY\n";
    }
} catch (Symfony\Component\HttpKernel\Exception\NotFoundHttpException |
         Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException $error) {
    // The application has no GET login route for the requested host.
}
"#;

pub(crate) async fn login(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let input =
        validate::appinstall_selection(params, &fs.system_path("/etc/passwd"), read_env, true)?;
    let user = &input.site_id.user;
    let domain = &input.site_id.domain;
    let _account = schedule::lock_account_for_launch(fs, user).map_err(schedule::schedule_busy)?;
    let _site = schedule::lock_site_job(fs, user, domain).map_err(schedule::schedule_busy)?;
    let config = fs
        .lock_configuration_for_read()
        .map_err(schedule::schedule_busy)?;
    let (install, discovered) = if let Some(id) = &input.installation_id {
        let (site, _) = crate::site::active_app_site(fs, user, domain)?;
        inventory::wordpress_by_id(fs, &site, id, deadline)?
    } else {
        let path = input.path.as_deref().ok_or_else(inventory::missing)?;
        let install = state::read(fs, &state::install_file(user, domain, path))?
            .ok_or_else(inventory::missing)?;
        if install.wordpress.is_some() {
            return Err(inventory::missing());
        }
        (install, None)
    };
    let path = &install.path;
    let site = schedule::active_site(fs, &install)?;
    let app = inventory::app_name(fs, &install)?.ok_or_else(inventory::missing)?;
    if !inventory::https(fs, domain)? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Issue SSL first to open app login for this site.",
        ));
    }
    if app == "laravel" && Pending::laravel_update_pending(fs, user, domain)? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Laravel update recovery is pending",
        ));
    }
    wordpress::check_update_recovery(fs, user, domain)?;
    let workdir = schedule::workdir(fs, &site, &install)?;
    if app == "joomla" {
        return Ok(json!({"app": app, "https": true}));
    }
    let php = laravel::Php::for_site(fs, user)?;
    let unit = schedule::site_unit(user, domain);
    let root = app_root(install.project.as_deref(), install.base.as_deref());
    let directory = site.app_directory(fs, path, &root).map_err(fs_error)?;
    let identity = Identity::of(&directory.metadata().map_err(fs_error)?);
    if let Some(discovered) = &discovered
        && discovered.identity != identity
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "WordPress installation directory changed.",
        ));
    }
    drop(config);
    if !schedule::scope_idle(ops, &unit).await {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "site app command is busy",
        ));
    }

    let command = |args: Vec<std::ffi::OsString>, input| ScopedCommand {
        slice: crate::account_slice::name(&site.user),
        workdir: &workdir,
        home: Path::new("/nonexistent"),
        owner: site.owner,
        argv: php
            .scope_command()
            .chain(
                [
                    "-d",
                    "display_errors=0",
                    "-d",
                    "zend.exception_ignore_args=1",
                ]
                .map(Into::into),
            )
            .chain(args)
            .collect(),
        input,
        input_file: None,
        output: None,
        seconds: 10,
        memory: 128,
        cleanup_timeout: Duration::from_secs(10),
    };
    let mut unsettled = false;
    if app == "laravel" {
        let output = command(
            vec![
                "-r".into(),
                LARAVEL_ROUTE.into(),
                "--".into(),
                format!("https://{domain}/login").into(),
            ],
            None,
        )
        .run(ops, deadline, &unit, &mut unsettled)
        .await
        .map_err(|error| safe_error(error, "Could not check the Laravel login route."))?;
        let path = if output.stdout.ends_with(b"LPANEL_LARAVEL_LOGIN_READY\n") {
            "/login"
        } else {
            "/"
        };
        return Ok(json!({"app": app, "https": true, "login_path": path}));
    }

    let token = database::new_operation_lock()?;
    let mut request = json!({
            "digest": HEXLOWER.encode(digest(&SHA256, token.as_bytes()).as_ref()),
            "origin": format!("https://{domain}"),
            "path": if path == "/" { "/".to_owned() } else { format!("{path}/") },
            "checksum": HEXLOWER.encode(digest(&SHA256, PLUGIN.as_bytes()).as_ref()),
    });
    let issue = |request: &Value| {
        let bytes = serde_json::to_vec(request).map_err(|error| fs_error(error.into()))?;
        Ok(command(
            wordpress::manager::bound_argv(
                wordpress::manager::login_command(domain, path, ISSUE),
                identity,
            ),
            Some(Zeroizing::new(bytes)),
        ))
    };
    let result = async {
        let output = issue(&request)?
            .run(ops, deadline, &unit, &mut unsettled)
            .await
            .map_err(|error| {
                safe_error(error, "Could not issue a WordPress administrator login.")
            })?;
        if !output.stdout.ends_with(b"LPANEL_LOGIN_ISSUED\n") {
            return Err(ResponseError::new(
                ErrorCode::CommandFailed,
                "WordPress did not confirm login issuance.",
            ));
        }
        command(
            vec!["-l".into()],
            Some(Zeroizing::new(PLUGIN.as_bytes().to_vec())),
        )
        .run(ops, deadline, &unit, &mut unsettled)
        .await
        .map_err(|error| safe_error(error, "Could not validate the WordPress login plugin."))?;
        let _config = fs
            .lock_configuration_for_read()
            .map_err(schedule::schedule_busy)?;
        check_deadline(deadline)?;
        let site = schedule::active_site(fs, &install)?;
        let current = site.app_directory(fs, path, &root).map_err(fs_error)?;
        if Identity::of(&current.metadata().map_err(fs_error)?) != identity
            || !inventory::https(fs, domain)?
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "WordPress site changed during login issuance.",
            ));
        }
        publish_wordpress_login_plugin(fs, &current, site.owner, PLUGIN).map_err(|_| {
            ResponseError::new(
                ErrorCode::CommandFailed,
                "Could not publish the WordPress login plugin.",
            )
        })
    }
    .await;
    if let Err(error) = result {
        let removal =
            remove_wordpress_login_plugin(&directory, site.owner, PLUGIN).map_err(fs_error);
        if !unsettled {
            // The raw token has not been released. Revoke only this attempt's grant.
            request["revoke"] = json!(true);
            let _ = issue(&request)?
                .run(
                    ops,
                    Instant::now() + Duration::from_secs(10),
                    &unit,
                    &mut unsettled,
                )
                .await;
        }
        if let Err(cleanup) = removal {
            return Err(super::rollback_error(&error, cleanup));
        }
        return Err(error);
    }
    let mut response = json!({"app": app, "https": true, "token": token});
    if input.installation_id.is_some() {
        response["path"] = json!(path);
    }
    Ok(response)
}

fn safe_error(error: ResponseError, message: &str) -> ResponseError {
    // The site controls PHP output. Return only fixed errors to the API.
    if matches!(error.code, ErrorCode::CommandFailed) {
        ResponseError::new(ErrorCode::CommandFailed, message)
    } else {
        error
    }
}
