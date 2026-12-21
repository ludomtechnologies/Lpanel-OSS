use std::path::Path;

use lpanel_proto::validate::webmail::Branding;

pub(super) const MARKER: &str = "# Managed by Lpanel webmail\n";
pub(super) const POOL_MARKER: &str = "; Managed by Lpanel webmail\n";

pub(super) fn nginx(host: &str, cert: &Path) -> String {
    format!(
        r#"{MARKER}limit_req_zone $binary_remote_addr zone=lpanel_webmail_login:1m rate=5r/s;
map $upstream_http_x_lpanel_webmail_controls $lpanel_webmail_script_attr {{
    default "'none'";
    1 "'unsafe-inline'";
}}
server {{
    listen 80;
    listen [::]:80;
    server_name {host};
    location ^~ /.well-known/acme-challenge/ {{
        root /var/lib/lpanel-acme;
        try_files $uri =404;
    }}
    location / {{ return 308 https://{host}/; }}
}}
server {{
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {host};
    ssl_certificate {cert}/fullchain.pem;
    ssl_certificate_key {cert}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    if ($host != {host}) {{ return 421; }}
    root /var/lib/roundcube/public_html;
    client_max_body_size 16m;
    access_log off;
    add_header Content-Security-Policy "default-src 'none'; script-src 'nonce-$request_id' 'strict-dynamic'; script-src-attr $lpanel_webmail_script_attr; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-src 'self' blob:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'" always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Strict-Transport-Security "max-age=86400" always;
    location = /_lpanel/brand.css {{ alias /etc/lpanel-webmail/brand.css; }}
    location = /_lpanel/controls.js {{ alias /etc/lpanel-webmail/controls.js; }}
    location = /_lpanel/logo.png {{ alias /etc/lpanel-webmail/brand-logo; }}
    location = /_lpanel/logo.jpeg {{ alias /etc/lpanel-webmail/brand-logo; }}
    location = /_lpanel/logo.gif {{ alias /etc/lpanel-webmail/brand-logo; }}
    location = /_lpanel/logo.webp {{ alias /etc/lpanel-webmail/brand-logo; }}
    location = / {{ rewrite ^ /index.php last; }}
    location = /index.php {{
        limit_req zone=lpanel_webmail_login burst=25 nodelay;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME /etc/lpanel-webmail/index.php;
        fastcgi_param HTTP_HOST {host};
        fastcgi_param HTTP_PROXY "";
        fastcgi_param LPANEL_WEBMAIL_NONCE $request_id;
        fastcgi_hide_header X-Lpanel-Webmail-Controls;
        fastcgi_pass unix:/run/php/lp-lpanel-webmail.sock;
    }}
    location ~ ^/(?:skins/elastic/|program/(?:js|resources)/|plugins/jqueryui/)(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.(?:css|js|png|gif|jpg|jpeg|ico|svg|woff2?|ttf|html|webp)$ {{
        try_files $uri =404;
    }}
    location / {{ return 404; }}
}}
"#,
        cert = cert.display(),
    )
}

pub(super) fn redirect(host: &str) -> String {
    format!("{MARKER}if ($uri ~ ^/webmail/?$) {{ return 302 https://{host}/; }}\n")
}

pub(super) fn pool() -> String {
    format!(
        r#"{POOL_MARKER}[lp-lpanel-webmail]
user = lpanel-webmail
group = lpanel-webmail
listen = /run/php/lp-lpanel-webmail.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 15s
pm.max_requests = 250
request_terminate_timeout = 90s
clear_env = yes
security.limit_extensions = .php
ping.path = /lpanel-ping
ping.response = lpanel-ready
php_admin_flag[cgi.fix_pathinfo] = off
php_admin_flag[display_errors] = off
php_admin_flag[opcache.validate_timestamps] = on
php_admin_value[opcache.revalidate_freq] = 0
php_admin_flag[session.cookie_secure] = on
php_admin_flag[session.cookie_httponly] = on
php_admin_value[session.cookie_samesite] = Lax
php_admin_value[session.gc_probability] = 1
php_admin_value[session.gc_divisor] = 100
php_admin_value[open_basedir] = /usr/share/roundcube:/usr/share/php:/usr/share/javascript:/usr/share/zoneinfo:/var/lib/roundcube:/var/lib/lpanel-webmail/data:/etc/lpanel-webmail:/etc/roundcube:/etc/ssl/certs
php_admin_value[upload_tmp_dir] = /var/lib/lpanel-webmail/data
php_admin_value[sys_temp_dir] = /var/lib/lpanel-webmail/data
php_admin_value[upload_max_filesize] = 12M
php_admin_value[post_max_size] = 16M
php_admin_value[sendmail_path] = /usr/bin/false
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen
"#
    )
}

pub(super) fn config(
    branding: &Branding,
    mail_host: &str,
    key: &str,
    submission: bool,
    logo_url: Option<&str>,
) -> String {
    let name = quote(&branding.name);
    let logo = logo_url.map_or_else(|| "null".into(), quote);
    let (smtp, receive_only) = if submission {
        ("tls://127.0.0.1:587", "false")
    } else {
        ("", "true")
    };
    format!(
        r#"<?php
$config['db_dsnw'] = 'sqlite:////var/lib/lpanel-webmail/data/webmail.sqlite?mode=0600';
$config['imap_host'] = 'ssl://127.0.0.1:993';
$config['imap_conn_options'] = ['ssl' => ['peer_name' => '{mail_host}', 'verify_peer' => true, 'verify_peer_name' => true]];
$config['smtp_host'] = '{smtp}';
$config['smtp_conn_options'] = $config['imap_conn_options'];
$config['smtp_user'] = '%u';
$config['smtp_pass'] = '%p';
$config['lpanel_receive_only'] = {receive_only};
$config['disabled_actions'] = {receive_only} ? [
    'mail.compose', 'mail.reply', 'mail.reply-all', 'mail.reply-list',
    'mail.forward', 'mail.bounce', 'mail.send', 'mail.sendmdn',
] : [];
$config['mdn_requests'] = {receive_only} ? 2 : 0;
$config['show_images'] = 0;
$config['dont_override'] = {receive_only} ? ['show_images', 'mdn_requests'] : ['show_images'];
$config['product_name'] = {name};
$config['skin_logo'] = {logo};
$config['skin'] = 'elastic';
$config['skins_allowed'] = ['elastic'];
$config['devel_mode'] = false;
$config['skin_include_php'] = false;
$config['plugins'] = ['lpanel_brand'];
$config['des_key'] = '{key}';
$config['temp_dir'] = '/var/lib/lpanel-webmail/data';
$config['log_driver'] = 'syslog';
$config['smtp_log'] = false;
$config['force_https'] = true;
$config['session_domain'] = '';
$config['login_username_filter'] = 'email';
$config['include_host_config'] = false;
$config['enable_installer'] = false;
$config['enable_spellcheck'] = false;
$config['display_product_info'] = 1;
"#
    )
}

pub(super) fn css(color: &str) -> String {
    format!(
        "#login-form .btn-primary, #layout-menu .special-buttons a {{ background-color: {color}; border-color: {color}; color: white; }}\n"
    )
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\\', "\\\\").replace('\'', "\\'"))
}
