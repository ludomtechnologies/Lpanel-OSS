use super::*;

fn assert_invalid<T: std::fmt::Debug>(result: Result<T, ResponseError>, value: &str) {
    let error = result.expect_err(value);
    assert!(
        matches!(error.code, ErrorCode::Validation),
        "{value:?}: {error:?}"
    );
}

#[test]
fn usernames_enforce_the_ascii_pattern_and_length() {
    for byte in 0..=127 {
        let ch = char::from(byte);
        let first = format!("{ch}aa");
        let rest = format!("aa{ch}");
        assert_eq!(
            account_name(&first).is_ok(),
            byte.is_ascii_lowercase(),
            "{first:?}"
        );
        assert_eq!(
            account_name(&rest).is_ok(),
            byte.is_ascii_lowercase() || byte.is_ascii_digit(),
            "{rest:?}"
        );
    }
    for value in ["", "ab", &"a".repeat(33), "../alice", "éloise", "ali\0ce"] {
        assert_invalid(account_name(value), value);
    }
    assert!(account_name("a00").is_ok());
    assert!(account_name(&"a".repeat(32)).is_ok());
}

#[test]
fn usernames_reject_builtin_and_low_uid_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let passwd = dir.path().join("passwd");
    fs::write(
        &passwd,
        b"daemon:x:1:1:\xff:/usr/sbin:/usr/sbin/nologin\n\
          system:x:999:1000::/home/system:/bin/false\n\
          alice:x:1000:999::/home/alice:/bin/false\n\
          dupe:x:1001:1001::/home/dupe:/bin/false\n\
          dupe:x:998:998::/nonexistent:/bin/false",
    )
    .unwrap();

    for value in [
        "root", "admin", "www-data", "nginx", "mysql", "lpanel", "postfix", "daemon", "system",
        "dupe",
    ] {
        assert_invalid(username_at(value, &passwd), value);
    }
    for value in ["alice", "daemon2", "ordinary"] {
        assert!(username_at(value, &passwd).is_ok(), "{value:?}");
    }
}

#[test]
fn usernames_fail_closed_on_passwd_errors() {
    let dir = tempfile::tempdir().unwrap();
    let passwd = dir.path().join("passwd");
    let error = username_at("alice", &passwd).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));

    fs::write(&passwd, "alice:x:bad-uid:1000::/home/alice:/bin/false\n").unwrap();
    let error = username_at("alice", &passwd).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));
}

#[test]
fn traffic_report_requires_an_explicit_client_id_or_admin_scope() {
    use serde_json::json;

    let mut params = json!({"user": "alice", "domain": "site.example.test", "month": "2026-12"})
        .as_object()
        .unwrap()
        .clone();
    let parse = |params: &Map<String, Value>| {
        traffic_report_params(params, system_domain_env).map(|(_, _, _, client_id)| client_id)
    };
    assert_invalid(parse(&params), "missing caller identity");
    for value in [
        json!(0),
        json!(-1),
        json!(true),
        json!("1"),
        json!(1.0),
        json!(u64::MAX),
    ] {
        params.insert("client_id".into(), value);
        assert_invalid(parse(&params), "invalid caller identity");
    }
    params.insert("client_id".into(), Value::Null);
    assert_eq!(parse(&params).unwrap(), None);
    params.insert("client_id".into(), json!(i64::MAX));
    assert_eq!(parse(&params).unwrap(), Some(i64::MAX));
}

#[test]
fn wordpress_copy_validates_modes_namespaces_and_domain_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let passwd = dir.path().join("passwd");
    fs::write(&passwd, "alice:x:1000:1000::/home/alice:/bin/false\n").unwrap();
    let validate_copy = |mode, source, destination, databases: Vec<&str>| {
        appinstall_params(
            serde_json::json!({
                "site_id": {"user": "alice", "domain": destination},
                "app": "wordpress", "version": "0.0", "path": "/",
                "db_name": "alice_new", "locale": "en_US",
                "admin_user": "admin", "admin_email": "admin@example.net",
                "wordpress_copy": {
                    "mode": mode, "source_domain": source, "installation_id": "a".repeat(32),
                    "backup_databases": databases,
                },
            })
            .as_object()
            .unwrap()
            .clone(),
            &passwd,
            system_domain_env,
        )
    };
    assert!(validate_copy("staging", "example.com", "stage.example.com", vec![]).is_ok());
    assert!(validate_copy("staging", "example.com", "stage-example.com", vec![]).is_err());
    assert!(validate_copy("clone", "example.com", "example.net", vec![]).is_ok());
    assert!(validate_copy("clone", "example.com", "example.com", vec![]).is_err());
    for (database, ok) in [("alice_live", true), ("bob_live", false)] {
        assert_eq!(
            validate_copy("push", "stage.example.com", "example.com", vec![database]).is_ok(),
            ok,
        );
    }
    assert!(validate_copy("push", "stage.example.com", "example.com", vec![]).is_err());
}

#[test]
fn domains_normalize_case_and_idna() {
    for (input, canonical) in [
        ("ExAmPlE.COM", "example.com"),
        ("BÜCHER。Example", "xn--bcher-kva.example"),
        ("bu\u{308}cher.example", "xn--bcher-kva.example"),
        ("XN--BCHER-KVA.EXAMPLE", "xn--bcher-kva.example"),
        ("faß.example", "xn--fa-hia.example"),
        ("A--B.c", "a--b.c"),
        ("ab--cd.example.test", "ab--cd.example.test"),
        ("1.example", "1.example"),
        ("example.123", "example.123"),
    ] {
        assert_eq!(normalize_domain(input).unwrap(), canonical);
    }
}

#[test]
fn domains_enforce_label_and_total_length_after_idna() {
    let label63 = "a".repeat(63);
    let label61 = "b".repeat(61);
    let max = format!("{label63}.{label63}.{label63}.{label61}");
    assert_eq!(max.len(), 253);
    assert_eq!(normalize_domain(&max).unwrap(), max);
    assert_invalid(normalize_domain(&format!("{max}b")), "254-byte domain");
    assert_invalid(
        normalize_domain(&format!("{label63}a.example")),
        "64-byte label",
    );

    let unicode_label = "é".repeat(57);
    let input = format!("{unicode_label}.example");
    let normalized = normalize_domain(&input).unwrap();
    assert_eq!(normalized.split_once('.').unwrap().0.len(), 63);
    assert_invalid(
        normalize_domain(&format!("{unicode_label}é.example")),
        "IDNA output exceeds 63 bytes",
    );
    let wide = max.replace('a', "ａ").replace('b', "ｂ");
    assert_eq!(normalize_domain(&wide).unwrap(), max);
}

#[test]
fn domains_reject_invalid_labels_and_path_like_inputs() {
    for value in [
        "",
        "localhost",
        ".example",
        "example.com.",
        "example..com",
        "-example.com",
        "example-.com",
        "example.-com",
        "ex_ample.com",
        " example.com",
        "example.com\n",
        "*.example.com",
        "https://example.com",
        "example.com:443",
        "user@example.com",
        "../example.com",
        "example.com/../elsewhere",
        "example.com\\elsewhere",
        "%2e%2e.example",
        "example／com",
        "exam\0ple.com",
        "exam\u{200d}ple.com",
        "xn--a.example",
    ] {
        assert_invalid(normalize_domain(value), value);
    }

    for byte in 0..=127 {
        let value = format!("a{}b.example", char::from(byte));
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-');
        assert_eq!(normalize_domain(&value).is_ok(), allowed, "{value:?}");
    }
}

#[test]
fn domains_reject_ip_literals() {
    for value in [
        "127.0.0.1",
        "192.0.2.1",
        "127.1",
        "127.0.1",
        "0177.0.0.1",
        "0x7F.1",
        "0x7F.0x",
        "2130706433",
        "１２７。０。０。１",
        "::1",
        "[2001:db8::1]",
        "::ffff:192.0.2.1",
    ] {
        assert_invalid(normalize_domain(value), value);
    }
}

fn system_domain_env(key: &str) -> Result<String, env::VarError> {
    let system_domains = [
        ("LPANEL_ADMIN_DOMAIN", "admin.example.org"),
        ("LPANEL_PANEL_DOMAIN", "panel.example.org"),
        ("LPANEL_MAIL_HOST", "mail.example.org"),
        ("LPANEL_LANDING_DOMAIN", "Bücher.example"),
        ("LPANEL_ACCOUNT_PORTAL_DOMAIN", "account.example.org"),
        ("LPANEL_AUTHOR_DOMAIN", "author.example.net"),
    ];
    system_domains
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, domain)| (*domain).into())
        .ok_or(env::VarError::NotPresent)
}

#[test]
fn domains_reserve_configured_system_names_and_their_subdomains() {
    for value in [
        "ADMIN.EXAMPLE.ORG",
        "panel.example.org",
        "mail.example.org",
        "account.example.org",
        "author.example.net",
        "xn--bcher-kva.example",
        "WWW。BÜCHER.EXAMPLE",
        "www.xn--bcher-kva.example",
        "deep.sub.admin.example.org",
        "shop.panel.example.org",
        "www.mail.example.org",
        "shop.xn--bcher-kva.example",
        "shop.account.example.org",
        "shop.author.example.net",
    ] {
        assert_invalid(domain_with_env(value, system_domain_env), value);
    }
    for value in [
        "example.org",
        "notpanel.example.org",
        "panel.example.org.other.example",
    ] {
        assert_eq!(domain_with_env(value, system_domain_env).unwrap(), value);
    }
}

#[test]
fn domains_fail_closed_when_each_required_setting_is_missing_or_empty() {
    for required in [
        "LPANEL_PANEL_DOMAIN",
        "LPANEL_MAIL_HOST",
        "LPANEL_LANDING_DOMAIN",
    ] {
        for empty in [false, true] {
            let error = domain_with_env("shop.example.org", |key| {
                if key != required {
                    system_domain_env(key)
                } else if empty {
                    Ok(String::new())
                } else {
                    Err(env::VarError::NotPresent)
                }
            })
            .unwrap_err();
            assert!(matches!(error.code, ErrorCode::Internal));
            assert!(error.message.contains(required));
        }
    }
}

#[test]
fn domains_allow_missing_or_empty_optional_settings() {
    for (optional, candidate) in [
        ("LPANEL_ADMIN_DOMAIN", "admin.example.org"),
        ("LPANEL_ACCOUNT_PORTAL_DOMAIN", "account.example.org"),
        ("LPANEL_AUTHOR_DOMAIN", "author.example.net"),
    ] {
        for empty in [false, true] {
            let name = domain_with_env(candidate, |key| {
                if key != optional {
                    system_domain_env(key)
                } else if empty {
                    Ok(String::new())
                } else {
                    Err(env::VarError::NotPresent)
                }
            })
            .unwrap();
            assert_eq!(name, candidate);
        }
    }
}

#[test]
fn domains_accept_installer_ascii_names_in_system_configuration() {
    // install.sh accepts these spellings as ASCII hostnames.
    for configured in ["xn--a.example", "landing.xn--a"] {
        let read_env = |key: &str| match key {
            "LPANEL_LANDING_DOMAIN" => Ok(configured.into()),
            _ => system_domain_env(key),
        };
        let candidate = "shop.example.org";
        assert_eq!(domain_with_env(candidate, read_env).unwrap(), candidate);
        for value in [configured, &format!("www.{configured}")] {
            assert_invalid(domain_with_env(value, read_env), value);
        }
    }
}

#[test]
fn domains_fail_closed_on_invalid_configuration() {
    let candidate = "shop.example.org";
    for bad_config in [
        "example..org",
        " ",
        "xn--a..example",
        "xn--a.123",
        "xn--a.ex/ample",
    ] {
        let error = domain_with_env(candidate, |key| match key {
            "LPANEL_ACCOUNT_PORTAL_DOMAIN" => Ok(bad_config.into()),
            _ => system_domain_env(key),
        })
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Internal));
        assert!(error.message.contains("LPANEL_ACCOUNT_PORTAL_DOMAIN"));
    }

    use std::os::unix::ffi::OsStringExt;
    let error = domain_with_env(candidate, |key| match key {
        "LPANEL_ACCOUNT_PORTAL_DOMAIN" => Err(env::VarError::NotUnicode(
            std::ffi::OsString::from_vec(vec![0xff]),
        )),
        _ => system_domain_env(key),
    })
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));
}

#[test]
fn php_versions_require_an_installed_fpm_directory() {
    let dir = tempfile::tempdir().unwrap();
    let php = dir.path().join("php");
    fs::create_dir_all(php.join("8.2/fpm")).unwrap();
    fs::create_dir_all(php.join("8.3/fpm")).unwrap();
    fs::create_dir_all(php.join("8.4/cli")).unwrap();
    fs::create_dir_all(php.join("8.5")).unwrap();
    fs::write(php.join("8.5/fpm"), b"").unwrap();
    fs::write(php.join("8.6"), b"").unwrap();
    fs::create_dir_all(dir.path().join("8.3/fpm")).unwrap();
    fs::create_dir_all(php.join("8.3.1/fpm")).unwrap();

    for value in ["8.2", "8.3"] {
        assert!(php_version_at(value, &php).is_ok(), "{value:?}");
    }
    for value in [
        "",
        "8",
        ".3",
        "8.",
        "8.4",
        "8.5",
        "8.6",
        "8.7",
        "8.3.1",
        "php8.3",
        "８.３",
        "8.3\0",
        "8.3 ",
        "../8.3",
        "8.3/.",
        "8.3/../8.2",
        php.join("8.3").to_str().unwrap(),
        &format!("8.{}", "3".repeat(254)),
    ] {
        assert_invalid(php_version_at(value, &php), value);
    }
    fs::remove_dir(php.join("8.2/fpm")).unwrap();
    assert_invalid(php_version_at("8.2", &php), "removed PHP version");
}

#[test]
fn phpmyadmin_install_params_accept_only_a_stable_version() {
    let valid = serde_json::json!({"version": "5.2.3"});
    assert_eq!(
        phpmyadmin_install_params(valid.as_object().unwrap()).unwrap(),
        "5.2.3"
    );
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({"version": 5}),
        serde_json::json!({"version": "5.2.3", "url": "https://example.test"}),
        serde_json::json!({"version": "../5.2.3"}),
        serde_json::json!({"version": "5.2.3%2F"}),
        serde_json::json!({"version": "5.2.3-rc1"}),
        serde_json::json!({"version": "5.02.3"}),
        serde_json::json!({"version": "５.2.3"}),
        serde_json::json!({"version": "5.2.3\n"}),
    ] {
        assert_invalid(
            phpmyadmin_install_params(invalid.as_object().unwrap()),
            &invalid.to_string(),
        );
    }
}

#[test]
fn database_identifiers_require_the_exact_owning_account_prefix() {
    for value in ["alice_0", "alice_a09", "alice_abcdefghijklmnop"] {
        assert!(db_identifier("alice", value).is_ok(), "{value:?}");
    }
    for value in [
        "alice_",
        "aliceabcdefghijklmnop",
        "alice_abcdefghijklmnop0",
        "alice2_db",
        "bob_db",
        "Alice_db",
        "alice_db_name",
        "alice_db-extra",
        "alice_Caps",
        "alice_é",
        "alice_../db",
        "alice_db\0",
        &format!("alice_{}", "x".repeat(59)),
    ] {
        assert_invalid(db_identifier("alice", value), value);
    }
    let max_user = "u".repeat(32);
    assert!(db_identifier(&max_user, &format!("{max_user}_{}", "x".repeat(16))).is_ok());
    for account in ["", "ab", "root", "../alice", "ali\0ce", &"u".repeat(33)] {
        assert_invalid(db_identifier(account, &format!("{account}_db")), account);
    }
}

#[test]
fn database_passwords_enforce_length_and_each_ascii_character() {
    for length in [0, 15, 16, 128, 129] {
        assert_eq!(
            db_password(&"a".repeat(length)).is_ok(),
            matches!(length, 16 | 128)
        );
    }
    for byte in 0..=127 {
        let password = format!("{}{}", "x".repeat(15), char::from(byte));
        let allowed = (32..=126).contains(&byte) && !b"'\"\\".contains(&byte);
        assert_eq!(db_password(&password).is_ok(), allowed, "ASCII byte {byte}");
    }
    let password = "secret-value-with-é";
    let error = db_password(password).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));
    assert!(!error.message.contains(password));
    assert!(db_password("valid-pswd-../ok").is_ok());
}
