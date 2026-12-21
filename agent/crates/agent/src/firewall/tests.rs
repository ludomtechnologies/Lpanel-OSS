use std::{os::unix::process::ExitStatusExt, process::Output};

use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth};

use super::*;

fn render(state: &State, now: u64, preview: Option<u64>, ftp: bool) -> rules::Rules {
    rules::render(state, now, preview, ftp, None, &BTreeSet::new())
}

const NOW: u64 = 2_000;

fn output(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

fn access() -> FirewallAccess {
    FirewallAccess {
        client_ip: "192.0.2.7".parse().unwrap(),
        ingress_ip: "2001:db8:1::a".parse().unwrap(),
    }
}

fn policy() -> FirewallPolicy {
    FirewallPolicy {
        enabled: true,
        allow: vec!["198.51.100.16/28".into(), "2001:db8:3::/48".into()],
        deny: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
        ..FirewallPolicy::default()
    }
}

fn preview() -> State {
    State {
        pending: Some(Pending {
            config: Configuration {
                policy: policy(),
                access: Some(access()),
                ..Configuration::default()
            },
            expires_at: NOW + 90,
        }),
        revision: 1,
        ..State::default()
    }
}

fn verified(rules: &rules::Rules) -> [io::Result<Output>; 3] {
    [
        Ok(output(0, "", "")),
        Ok(output(0, "", "")),
        Ok(output(0, &rules.marker, "")),
    ]
}

fn ops(fs: FsRoot, runner: FakeRunner) -> Operations {
    Operations::new(fs, std::sync::Arc::new(runner), RecoveryHealth::default())
}

fn load(fs: &FsRoot) -> Option<State> {
    Journal::load(fs).unwrap().1
}

fn persist(fs: &FsRoot, state: &State) -> Journal {
    let (mut journal, _) = Journal::load(fs).unwrap();
    journal.begin(fs, state, Status::Applying).unwrap();
    journal.commit(fs, state).unwrap();
    journal
}

#[test]
fn submission_requires_both_ports_in_a_default_drop_firewall() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    assert!(submission_ports_allowed(&fs).unwrap());

    let mut state = State {
        config: Configuration {
            policy: FirewallPolicy {
                default_drop: true,
                ..policy()
            },
            ..Configuration::default()
        },
        ..State::default()
    };
    persist(&fs, &state);
    assert!(submission_ports_allowed(&fs).unwrap());

    state.config.policy.tcp_ports.retain(|port| *port != 465);
    persist(&fs, &state);
    assert!(!submission_ports_allowed(&fs).unwrap());
}

#[tokio::test]
async fn loopback_smtp_trusts_only_panel_system_uids_and_reserves_the_probe_source() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    std::fs::create_dir(dir.path().join("etc")).unwrap();
    std::fs::write(
        dir.path().join("etc/passwd"),
        concat!(
            "lpanel:x:980:980::/var/lib/lpanel:/usr/sbin/nologin\n",
            "postfix:x:981:981::/var/spool/postfix:/usr/sbin/nologin\n",
            "tenant:x:1001:1001::/home/tenant:/usr/sbin/nologin\n",
        ),
    )
    .unwrap();
    let runner = FakeRunner::new((0..3).map(|_| Ok(output(0, "", ""))));
    restore_smtp_network(&fs, &runner).await.unwrap();
    let calls = runner.calls();
    assert_eq!(calls[0].args, ["-c", "-f", "-"]);
    assert_eq!(calls[1].args, ["-f", "-"]);
    assert_eq!(calls[0].stdin_bytes(), calls[1].stdin_bytes());
    let rules = std::str::from_utf8(calls[1].stdin_bytes().unwrap()).unwrap();
    assert!(rules.contains("oifname \"lo\" tcp dport 25 meta skuid != { 0, 980, 981 } reject"));
    assert!(
        rules.contains("ip saddr 127.255.0.0/16 tcp dport { 465, 587 } meta skuid != 0 reject")
    );
    assert!(rules.contains("fd6c:7061:6e65:0:3e9::1 . 1001"));
    assert!(rules.contains("ip6 saddr . meta skuid != @relay_uids reject"));
    assert_eq!(
        calls[2].args,
        [
            "-6",
            "route",
            "replace",
            "local",
            "fd6c:7061:6e65::/48",
            "dev",
            "lo"
        ]
    );
}

#[test]
fn rules_render_independent_ipv4_and_ipv6_lists_and_timed_preview() {
    let mut state = preview();
    state.bans = vec![
        Ban {
            ip: "203.0.113.11".parse().unwrap(),
            source: Source::Ssh,
            expires_at: NOW + 42,
        },
        Ban {
            ip: "2001:db8:2::10".parse().unwrap(),
            source: Source::Postfix,
            expires_at: NOW,
        },
    ];
    let rendered = render(&state, NOW, Some(90), false);
    let batch = rendered.batch;
    assert!(
        batch.starts_with("add table inet lpanel_firewall\ndelete table inet lpanel_firewall\n")
    );
    assert!(batch.contains("ipv4 timeout 90s, ipv6 timeout 90s"));
    assert!(batch.contains("meta nfproto @preview_lease jump preview\n    jump confirmed"));
    assert!(batch.contains("203.0.113.11 timeout 42s"));
    assert!(!batch.contains("2001:db8:2::10"));
    assert!(batch.contains("elements = { 2001:db8:3::/48 }"));
    assert!(batch.contains("elements = { 192.0.2.0/24 }"));
    let chain = batch.split("chain preview").nth(1).unwrap();
    assert!(chain.starts_with(" {\n    ip saddr @preview_deny4 drop\n"));
    for exception in [
        "iifname",
        "ct direction reply",
        "meta l4proto",
        "udp sport",
        "ip saddr 192.0.2.7 tcp dport { 80, 443 } accept",
        "ip6 saddr 2001:db8:1::a tcp dport { 80, 443 } accept",
        "@preview_allow4 accept",
    ] {
        assert!(chain.find("@preview_deny6 drop").unwrap() < chain.find(exception).unwrap());
    }
    assert!(
        chain.contains(
            "tcp dport { 22, 25, 80, 110, 143, 443, 465, 587, 993, 995 } accept\n    drop"
        )
    );
    assert!(batch.contains("tcp dport @ftp_ports jump ftps_listener\n    accept\n  }"));
    assert!(!batch.contains("flush ruleset"));
}

#[test]
fn admin_exception_follows_denies_and_covers_only_panel_ports() {
    for address in ["192.0.2.7", "2001:db8::7"] {
        let ip = address.parse::<IpAddr>().unwrap();
        let access = FirewallAccess {
            client_ip: ip,
            ingress_ip: ip,
        };
        let state = State {
            config: Configuration {
                access: Some(access),
                policy: policy(),
                ..Configuration::default()
            },
            ..State::default()
        };
        let batch = render(&state, NOW, None, false).batch;
        let chain = batch.split_once("chain confirmed {").unwrap().1;
        let family = if ip.is_ipv4() { "ip" } else { "ip6" };
        let suffix = if ip.is_ipv4() { 4 } else { 6 };
        let exception = format!("{family} saddr {ip} tcp dport {{ 80, 443 }} accept");
        let deny = format!("{family} saddr @confirmed_deny{suffix} drop");
        assert_eq!(chain.matches(&format!("{family} saddr {ip} ")).count(), 1);
        assert!(chain.find(&deny).unwrap() < chain.find(&exception).unwrap());
        assert!(chain.find(&deny).unwrap() < chain.find("tcp dport { 22, 25,").unwrap());
    }
}

#[test]
fn mysql_gate_precedes_general_admission_in_both_firewall_policies() {
    let mut state = preview();
    let config = &mut state.pending.as_mut().unwrap().config;
    config.policy.default_drop = false;
    config.policy.tcp_ports.insert(3306);
    state.config = config.clone();
    let sources = ["198.51.100.0/24", "198.51.100.8", "2001:db8::8"]
        .into_iter()
        .map(|source| MysqlSource::try_from(source.to_owned()).unwrap())
        .collect();
    let batch = rules::render(&state, NOW, Some(90), false, None, &sources).batch;
    assert!(batch.contains(
        "chain mysql_listener {\n    ip saddr 198.51.100.0/24 accept\n    ip saddr 198.51.100.8 accept\n    ip6 saddr 2001:db8::8 accept\n    drop comment \"Lpanel MySQL "
    ));
    for name in ["preview", "confirmed"] {
        let chain = batch.split_once(&format!("chain {name} {{")).unwrap().1;
        let gate = chain.find("tcp dport 3306 jump mysql_listener").unwrap();
        assert!(gate < chain.find(&format!("@{name}_allow4 accept")).unwrap());
        assert!(gate < chain.find("3306 } accept").unwrap());
    }
    assert!(
        render(&state, NOW, Some(90), false)
            .batch
            .contains("chain mysql_listener {\n    drop comment \"Lpanel MySQL ")
    );
    state.pending = None;
    state.config.policy.enabled = false;
    assert!(
        !rules::render(&state, NOW, None, false, None, &sources)
            .batch
            .contains("jump mysql_listener")
    );
}

#[tokio::test]
async fn mysql_firewall_rebuild_verifies_the_source_chain() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let state = State::default();
    persist(&fs, &state);
    let sources = [MysqlSource::try_from("198.51.100.8".to_owned()).unwrap()].into();
    let new_rules = rules::render(&state, NOW, None, false, None, &sources);
    let (_, marker) = rules::mysql_rules(&sources);
    let bind = Some("203.0.113.8".parse().unwrap());
    let ingress = rules::mysql_ingress(bind, &sources);
    let changed_rule = ingress.batch.replace(
        "ip saddr 198.51.100.8 accept",
        "ip saddr 198.51.100.9 accept",
    );
    let runner = FakeRunner::new([Ok(output(0, &changed_rule, ""))]);
    assert!(verify_mysql_ingress(&runner, bind, &sources).await.is_err());
    for (listing, success) in [(marker.as_str(), true), ("stale source chain", false)] {
        let runner = FakeRunner::new(
            [Ok(output(1, "", "missing chain"))]
                .into_iter()
                .chain(verified(&new_rules))
                .chain([Ok(output(0, listing, ""))])
                .chain([
                    Ok(output(0, "", "")),
                    Ok(output(0, "", "")),
                    Ok(output(0, &ingress.batch, "")),
                ]),
        );
        assert_eq!(
            set_mysql_ports(&fs, &runner, bind, &sources).await.is_ok(),
            success
        );
    }
}

#[test]
fn proxied_policy_protects_http_on_all_trusted_edges() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let parent = fs.system_path("/etc/nginx/conf.d");
    std::fs::create_dir_all(parent).unwrap();
    std::fs::write(
        fs.system_path(NGINX_REAL_IP),
        "set_real_ip_from 198.51.100.0/24;\nset_real_ip_from 2001:db8:1::/48;\n",
    )
    .unwrap();
    let config = Configuration::new(
        &fs,
        FirewallPolicy {
            tcp_ports: [22, 443, 993].into(),
            ..policy()
        },
        access(),
    );
    assert_eq!(config.proxy_networks.len(), 2);
    let state = State {
        config,
        ..State::default()
    };
    let batch = render(&state, NOW, None, false).batch;
    let chain = batch.split("chain confirmed").nth(1).unwrap();
    assert!(batch.contains("elements = { 198.51.100.0/24 }"));
    let proxy = "ip saddr @confirmed_proxies4 tcp dport { 443 } accept";
    assert!(chain.find("@confirmed_deny4 drop").unwrap() < chain.find(proxy).unwrap());
    assert!(chain.contains("ip6 saddr @confirmed_proxies6 tcp dport { 443 } accept"));
    assert!(!chain.contains("saddr 2001:db8:1::a"));

    let direct = FirewallAccess {
        ingress_ip: access().client_ip,
        ..access()
    };
    assert!(
        Configuration::new(&fs, policy(), direct)
            .proxy_networks
            .is_empty()
    );
}

#[tokio::test]
async fn proxy_refresh_waits_for_nginx_and_replaces_both_address_families() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let conf = fs.system_path(NGINX_REAL_IP);
    std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
    let old_ranges = "set_real_ip_from 198.51.100.0/24;\nset_real_ip_from 2001:db8:1::/48;\n";
    let new_ranges = "set_real_ip_from 203.0.113.0/24;\nset_real_ip_from 2001:db8:2::/48;\n";
    std::fs::write(&conf, old_ranges).unwrap();
    let config = Configuration {
        cloudflare: false, // Legacy records only carry the ranges.
        ..Configuration::new(&fs, policy(), access())
    };
    let old = State {
        config: config.clone(),
        pending: Some(Pending {
            config,
            expires_at: NOW + 90,
        }),
        ..State::default()
    };
    let mut refreshed = confirmed(old.clone());
    refreshed.config.cloudflare = true;
    refreshed.config.proxy_networks = vec!["203.0.113.0/24".into(), "2001:db8:2::/48".into()];
    let applied = render(&refreshed, NOW, None, false);
    let mut no_ranges = refreshed.clone();
    no_ranges.config.proxy_networks.clear();
    let empty = render(&no_ranges, NOW, None, false);
    let runner = std::sync::Arc::new(FakeRunner::new(
        verified(&applied)
            .into_iter()
            .chain(verified(&empty))
            .chain(verified(&applied)),
    ));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    let mut fw = Firewall {
        state: Some(old),
        preview_deadline: Some(Instant::now() + PREVIEW),
        ..Firewall::default()
    };

    let lock = fs.lock_configuration().unwrap();
    std::fs::write(&conf, new_ranges).unwrap();
    fw.sync_proxies(&ops, NOW).await.unwrap();
    assert!(runner.calls().is_empty());
    std::fs::write(&conf, old_ranges).unwrap();
    drop(lock);
    fw.sync_proxies(&ops, NOW).await.unwrap();
    assert!(runner.calls().is_empty());

    std::fs::write(&conf, new_ranges).unwrap();
    fw.sync_proxies(&ops, NOW).await.unwrap();
    assert_eq!(
        runner.calls()[1].stdin_bytes(),
        Some(applied.batch.as_bytes())
    );
    assert!(!applied.batch.contains("198.51.100.0/24"));
    assert!(!applied.batch.contains("2001:db8:1::"));
    assert!(applied.batch.contains("203.0.113.0/24"));
    assert!(applied.batch.contains("2001:db8:2::/48"));
    let record = load(&fs).unwrap();
    assert_eq!(
        record.config.proxy_networks,
        refreshed.config.proxy_networks
    );
    assert!(record.pending.is_none());
    assert_eq!(record.revision, 1);

    std::fs::remove_file(&conf).unwrap();
    fw.sync_proxies(&ops, NOW).await.unwrap();
    let persisted = load(&fs).unwrap();
    assert!(persisted.config.proxy_networks.is_empty());
    assert!(persisted.config.uses_cloudflare());
    assert!(!empty.batch.contains("saddr 2001:db8:1::a"));
    fw.state = Some(persisted);
    std::fs::write(&conf, new_ranges).unwrap();
    fw.sync_proxies(&ops, NOW).await.unwrap();
    assert_eq!(
        runner.calls()[7].stdin_bytes(),
        Some(applied.batch.as_bytes())
    );
}

#[tokio::test(start_paused = true)]
async fn confirmation_at_the_deadline_cannot_commit_the_preview() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let pending = preview();
    let runner = FakeRunner::new([Ok(output(0, "", ""))]);
    let ops = ops(fs.clone(), runner);
    let tick = Instant::now();
    let mut fw = Firewall {
        state: Some(pending.clone()),
        preview_deadline: Some(tick),
        ..Firewall::default()
    };
    let mut journal = Journal::default();
    journal.begin(&fs, &pending, Status::Previewing).unwrap();
    assert!(
        fw.handle(
            &ops,
            Request::Decide(1, access(), true),
            NOW,
            tick,
            tick + PREVIEW
        )
        .await
        .is_err()
    );
    let record = load(&fs).unwrap();
    assert!(record.pending.is_none());
    assert!(!record.config.policy.enabled);
}

#[tokio::test]
async fn removal_checks_that_the_managed_table_is_absent() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let state = State {
        config: Configuration {
            policy: policy(),
            ..Configuration::default()
        },
        ..State::default()
    };
    persist(&fs, &state);
    for table in ["lpanel_firewall", "unrelated"] {
        let restored = render(&state, NOW, None, false);
        let runner = FakeRunner::new(
            [
                Ok(output(0, "", "")),
                Ok(output(0, "", "")),
                Ok(output(0, &format!("table inet {table}\n"), "")),
            ]
            .into_iter()
            .chain(verified(&restored)),
        );
        assert_eq!(
            remove(&fs, &runner, true).await.is_ok(),
            table == "unrelated"
        );
        let calls = runner.calls();
        if table == "unrelated" {
            assert_eq!(calls.len(), 3);
        } else {
            assert_eq!(calls.len(), 6);
            assert_eq!(calls[4].stdin_bytes(), Some(restored.batch.as_bytes()));
            assert!(load(&fs).unwrap().config.policy.enabled);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn watchdog_rolls_back_and_rejects_a_stale_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let pending = preview();
    let restored = State {
        revision: 2,
        ..State::default()
    };
    let runner = FakeRunner::new(
        verified(&render(&pending, NOW, Some(90), false))
            .into_iter()
            .chain(verified(&render(&restored, NOW + 90, None, false))),
    );
    let ops = ops(fs.clone(), runner);
    let mut fw = Firewall::default();
    let tick = Instant::now();
    fw.settle(&ops, NOW, tick).await.unwrap();
    fw.handle(
        &ops,
        Request::Stage(policy(), 0, access()),
        NOW,
        tick,
        tick + PREVIEW,
    )
    .await
    .unwrap();
    tokio::time::advance(Duration::from_secs(89)).await;
    fw.settle(&ops, NOW + 89, Instant::now()).await.unwrap();
    assert!(fw.state.as_ref().unwrap().pending.is_some());
    tokio::time::advance(Duration::from_secs(1)).await;
    fw.settle(&ops, NOW + 90, Instant::now()).await.unwrap();
    assert_eq!(load(&fs).unwrap().revision, 2);
    assert!(!fw.state.as_ref().unwrap().config.policy.enabled);
    assert!(matches!(
        fw.handle(
            &ops,
            Request::Decide(1, access(), true),
            NOW + 90,
            Instant::now(),
            Instant::now() + PREVIEW,
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Conflict
    ));
}

#[tokio::test(start_paused = true)]
async fn preview_only_port_is_filtered_on_cancel_and_lease_expiry() {
    for timeout in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        let mut pending = preview();
        pending.config = Configuration {
            policy: FirewallPolicy {
                tcp_ports: [443].into(),
                ..policy()
            },
            access: Some(access()),
            ..Configuration::default()
        };
        pending.pending.as_mut().unwrap().config.policy.tcp_ports = [443, 8443].into();
        let preview_rules = render(&pending, NOW, Some(90), false);
        let preview_chain = preview_rules.batch.split("chain preview {").nth(1).unwrap();
        assert!(preview_chain.contains("tcp dport { 443, 8443 } accept"));
        let after_lease = preview_rules
            .batch
            .split("chain confirmed {")
            .nth(1)
            .unwrap();
        let (confirmed_chain, input) = after_lease.split_once("chain input {").unwrap();
        assert!(confirmed_chain.contains("tcp dport { 443 } accept\n    drop"));
        assert!(!confirmed_chain.contains("8443"));
        assert_eq!(confirmed_chain.matches("ct state").count(), 1);
        assert!(confirmed_chain.contains("ct direction reply ct state established,related accept"));
        assert!(!input.contains("ct state"));
        assert!(input.contains("meta nfproto @preview_lease jump preview\n    jump confirmed"));

        let restored = confirmed(pending.clone());
        let applied = render(&restored, NOW, None, false);
        let runner = std::sync::Arc::new(FakeRunner::new(verified(&applied)));
        let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
        let tick = Instant::now();
        let mut fw = Firewall {
            state: Some(pending),
            preview_deadline: Some(tick + PREVIEW),
            ..Firewall::default()
        };
        if timeout {
            fw.settle(&ops, NOW + 90, tick + PREVIEW).await.unwrap();
        } else {
            fw.handle(
                &ops,
                Request::Decide(1, access(), false),
                NOW,
                tick,
                tick + PREVIEW,
            )
            .await
            .unwrap();
        }
        let commands = runner.calls();
        assert_eq!(commands[1].stdin_bytes(), Some(applied.batch.as_bytes()));
        assert!(!applied.batch.contains("8443"));
        assert!(!applied.batch.contains("preview_lease"));
        assert_eq!(applied.batch.matches("ct state").count(), 1);
        assert!(
            applied
                .batch
                .contains("ct direction reply ct state established,related accept")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn boot_installs_only_the_confirmed_policy_and_keeps_unexpired_bans() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let mut old = preview();
    old.config = Configuration {
        policy: policy(),
        access: Some(access()),
        ..Configuration::default()
    };
    old.bans.push(Ban {
        ip: "203.0.113.9".parse().unwrap(),
        source: Source::Panel,
        expires_at: NOW + 100,
    });
    old.bans.push(Ban {
        ip: "203.0.113.10".parse().unwrap(),
        source: Source::Ssh,
        expires_at: NOW + 3,
    });
    let mut journal = persist(&fs, &confirmed(old.clone()));
    journal.begin(&fs, &old, Status::Previewing).unwrap();
    let mut restored = confirmed(old);
    restored.bans.pop();
    let rendered = render(&restored, NOW + 4, None, false);
    let runner = FakeRunner::new(verified(&rendered).into_iter().take(2));
    restore_at_boot(&fs, &runner, NOW + 4).await.unwrap();
    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].stdin_bytes(), Some(rendered.batch.as_bytes()));
    assert_eq!(calls[1].stdin_bytes(), Some(rendered.batch.as_bytes()));
    assert!(!rendered.batch.contains("preview_lease"));
    let record = load(&fs).unwrap();
    assert!(record.pending.is_none());
    assert_eq!(record.bans.len(), 2); // Expired bans are omitted from the boot rules.
    assert_eq!(record.bans[0].expires_at, NOW + 100);
}

#[tokio::test]
async fn boot_leaves_previous_rules_in_place_when_the_atomic_batch_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let mut state = State::default();
    state.config.policy = FirewallPolicy {
        enabled: true,
        tcp_ports: [80, 443, 2222].into(),
        ..FirewallPolicy::default()
    };
    persist(&fs, &state);
    let runner = FakeRunner::new([
        Ok(output(0, "", "")),
        Ok(output(1, "", "transaction rejected")),
    ]);
    assert!(restore_at_boot(&fs, &runner, NOW).await.is_err());
    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].args, ["--check", "--file", "-"]);
    assert_eq!(calls[1].args, ["--file", "-"]);
    assert_eq!(calls[0].stdin_bytes(), calls[1].stdin_bytes());
    let batch = std::str::from_utf8(calls[1].stdin_bytes().unwrap()).unwrap();
    assert!(batch.contains("tcp dport { 80, 443, 2222 } accept\n    drop"));
    assert!(!batch.contains("flush"));
}

#[tokio::test(start_paused = true)]
async fn startup_reports_failed_boot_restore_and_retries_the_highest_committed_generation() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    std::fs::create_dir(fs.system_path("/run")).unwrap();
    std::fs::write(fs.system_path(BOOT_RESTORE_FAILURE), b"").unwrap();
    persist(&fs, &State::default());
    let mut state = State::default();
    state.config.policy = FirewallPolicy {
        enabled: true,
        brute_force: false,
        tcp_ports: [80, 443, 2222].into(),
        ..FirewallPolicy::default()
    };
    let mut journal = persist(&fs, &state);
    journal.begin(&fs, &preview(), Status::Previewing).unwrap();
    let rendered = render(&state, NOW, None, false);
    let runner = std::sync::Arc::new(FakeRunner::new(
        [
            Ok(output(1, "", "table missing")),
            Ok(output(0, "", "")),
            Ok(output(1, "", "transaction rejected")),
            Ok(output(1, "", "table missing")),
        ]
        .into_iter()
        .chain(verified(&rendered)),
    ));
    let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
    let watchdog = watch(&ops);
    tokio::pin!(watchdog);
    tokio::select! {
        _ = &mut watchdog => panic!("watchdog exited"),
        () = tokio::time::sleep(Duration::from_millis(1500)) => {}
    }
    let calls = runner.calls();
    assert_eq!(calls.len(), 7);
    for index in [2, 5] {
        assert_eq!(calls[index].args, ["--file", "-"]);
        assert_eq!(calls[index].stdin_bytes(), Some(rendered.batch.as_bytes()));
    }
    let response = crate::dispatch_with_context(
        br#"{"id":"boot-health","op":"system.info","params":{}}"#,
        Instant::now() + Duration::from_secs(10),
        &ops,
    )
    .await;
    let response = serde_json::to_value(response).unwrap();
    assert_eq!(
        response["result"]["health"],
        json!({
            "status": "degraded",
            "recovery_errors": [{"service": "lpanel-panel-firewall.service", "message": "firewall boot restore failed"}],
        })
    );
}

#[tokio::test(start_paused = true)]
async fn an_unverified_apply_restores_the_previous_rules() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let runner = FakeRunner::new(
        [
            Ok(output(0, "", "")),
            Ok(output(0, "", "")),
            Ok(output(0, "wrong generation", "")),
        ]
        .into_iter()
        .chain(verified(&render(&State::default(), NOW, None, false))),
    );
    let ops = ops(fs.clone(), runner);
    let mut fw = Firewall::default();
    let tick = Instant::now();
    fw.settle(&ops, NOW, tick).await.unwrap();
    assert!(matches!(
        fw.handle(
            &ops,
            Request::Stage(policy(), 0, access()),
            NOW,
            tick,
            tick + PREVIEW
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::CommandFailed
    ));
    assert!(!fw.recovering);
    assert!(!load(&fs).unwrap().config.policy.enabled);
    assert!(fw.state.as_ref().unwrap().pending.is_none());
}

#[tokio::test(start_paused = true)]
async fn every_commit_write_failure_preserves_the_previous_generation_after_restart() {
    use crate::fs_root::AtomicWriteStep;

    for step in [
        AtomicWriteStep::Write,
        AtomicWriteStep::SyncFile,
        AtomicWriteStep::SyncBackup,
        AtomicWriteStep::Rename,
        AtomicWriteStep::SyncDirectory,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        let mut pending = preview();
        pending.config.policy.enabled = true;
        pending.config.policy.tcp_ports = [22, 443].into();
        let previous = State {
            config: pending.config.clone(),
            ..State::default()
        };
        let mut journal = persist(&fs, &previous);
        journal.begin(&fs, &pending, Status::Previewing).unwrap();
        let candidate = State {
            config: pending.pending.as_ref().unwrap().config.clone(),
            revision: 2,
            ..previous.clone()
        };
        let runner = FakeRunner::new(
            verified(&render(&candidate, NOW, None, false))
                .into_iter()
                .chain([Ok(output(1, "", "could not validate during live rollback"))]),
        );
        let ops = ops(fs.clone(), runner);
        let tick = Instant::now();
        let mut fw = Firewall {
            state: Some(pending),
            journal,
            preview_deadline: Some(tick + PREVIEW),
            ..Firewall::default()
        };
        fs.fail_next_atomic_replacement(step);
        let error = fw
            .handle(
                &ops,
                Request::Decide(1, access(), true),
                NOW,
                tick,
                tick + PREVIEW,
            )
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Internal), "{step:?}");
        assert!(fw.recovering, "{step:?}");

        let restarted = FsRoot::new(dir.path()).unwrap();
        assert_eq!(
            load(&restarted).unwrap().config.policy.tcp_ports,
            [22, 443].into(),
            "{step:?}"
        );
        let restored = render(&previous, NOW, None, false);
        let runner = FakeRunner::new(verified(&restored));
        restore_at_boot(&restarted, &runner, NOW).await.unwrap();
        assert_eq!(
            runner.calls()[1].stdin_bytes(),
            Some(restored.batch.as_bytes()),
            "{step:?}"
        );
    }
}

#[tokio::test]
async fn boot_keeps_the_highest_committed_generation_over_stale_records() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    persist(&fs, &State::default());
    let mut state = confirmed(preview());
    state.config.policy = policy();
    let mut journal = persist(&fs, &state);
    journal.begin(&fs, &preview(), Status::Previewing).unwrap();

    // An old applying guard must not take precedence over generation records.
    std::fs::write(
        fs.system_path("/var/lib/lpanel-agent/firewall/commit-guard.json"),
        b"stale",
    )
    .unwrap();
    let rendered = render(&state, NOW, None, false);
    let runner = FakeRunner::new(verified(&rendered).into_iter().take(2));
    restore_at_boot(&fs, &runner, NOW).await.unwrap();
    assert_eq!(
        runner.calls()[1].stdin_bytes(),
        Some(rendered.batch.as_bytes())
    );
    let runner = FakeRunner::new([Ok(output(0, &rendered.marker, ""))]);
    let ops = ops(fs, runner);
    let mut fw = Firewall::default();
    fw.settle(&ops, NOW, Instant::now()).await.unwrap();
    assert!(fw.state.unwrap().config.policy.enabled);
}

#[tokio::test(start_paused = true)]
async fn confirmed_policy_bans_at_threshold_and_unban_resets_the_counter() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    let mut confirmed = preview();
    confirmed.config = confirmed.pending.take().unwrap().config;
    confirmed.revision = 2;
    let mut banned = confirmed.clone();
    let ip = "203.0.113.7".parse().unwrap();
    banned.bans.push(Ban {
        ip,
        source: Source::Ssh,
        expires_at: NOW + BAN_SECONDS,
    });
    let runner = FakeRunner::new(
        verified(&render(&preview(), NOW, Some(90), false))
            .into_iter()
            .chain(verified(&render(&confirmed, NOW, None, false)))
            .chain(verified(&render(&banned, NOW, None, false)))
            .chain(verified(&render(&confirmed, NOW, None, false))),
    );
    let ops = ops(fs.clone(), runner);
    let mut fw = Firewall::default();
    let tick = Instant::now();
    fw.settle(&ops, NOW, tick).await.unwrap();
    fw.handle(
        &ops,
        Request::Stage(policy(), 0, access()),
        NOW,
        tick,
        tick + PREVIEW,
    )
    .await
    .unwrap();
    assert!(
        fw.handle(
            &ops,
            Request::Decide(
                1,
                FirewallAccess {
                    client_ip: ip,
                    ..access()
                },
                true
            ),
            NOW,
            tick,
            tick + PREVIEW,
        )
        .await
        .is_err()
    );
    fw.handle(
        &ops,
        Request::Decide(1, access(), true),
        NOW,
        tick,
        tick + PREVIEW,
    )
    .await
    .unwrap();
    for address in [
        access().client_ip,
        access().ingress_ip,
        "198.51.100.17".parse().unwrap(),
    ] {
        fw.observe(
            &ops,
            (0..10)
                .map(|_| Event {
                    ip: address,
                    source: Source::Panel,
                    count: 1,
                })
                .collect(),
            NOW,
            tick,
        )
        .await
        .unwrap();
    }
    fw.observe(
        &ops,
        (0..5)
            .map(|_| Event {
                ip,
                source: Source::Ssh,
                count: 1,
            })
            .collect(),
        NOW,
        tick,
    )
    .await
    .unwrap();
    assert!(fw.state.as_ref().unwrap().bans.is_empty());
    fw.observe(
        &ops,
        vec![Event {
            ip,
            source: Source::Ssh,
            count: 1,
        }],
        NOW,
        tick,
    )
    .await
    .unwrap();
    assert_eq!(fw.state.as_ref().unwrap().bans[0].ip, ip);
    fw.handle(&ops, Request::Unban(ip), NOW, tick, tick + PREVIEW)
        .await
        .unwrap();
    assert!(fw.state.as_ref().unwrap().bans.is_empty());
}

#[test]
fn authentication_log_fixtures_only_use_addresses_from_trusted_records() {
    let file = include_str!("fixtures/auth.jsonl");
    let actual = file
        .lines()
        .filter_map(|line| logs::parse(line.as_bytes()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            ("192.0.2.1", Source::Ssh, 1),
            ("2001:db8::1", Source::Ssh, 1),
            ("192.0.2.2", Source::Postfix, 1),
            ("2001:db8::3", Source::Dovecot, 2),
            ("192.0.2.3", Source::Dovecot, 1),
            ("192.0.2.4", Source::Nginx, 1),
            ("192.0.2.5", Source::Panel, 1),
        ]
        .map(|(ip, source, count)| Event {
            ip: ip.parse().unwrap(),
            source,
            count,
        })
    );
}

#[test]
fn submission_failures_reuse_the_postfix_ban_source() {
    let submission = include_str!("fixtures/auth.jsonl")
        .lines()
        .find(|line| line.contains("postfix/submission/smtpd"))
        .unwrap();
    let expected = logs::parse(submission.as_bytes()).unwrap();
    for port in [465, 587] {
        let line = submission.replace(
            "postfix/submission/",
            &format!("postfix/submission-{port}/"),
        );
        assert_eq!(logs::parse(line.as_bytes()).as_ref(), Some(&expected));
    }
}

#[tokio::test]
async fn journal_pages_resume_from_the_last_complete_record_in_a_busy_interval() {
    use crate::command::MAX_CAPTURE_BYTES;

    let fixture = include_str!("fixtures/auth.jsonl")
        .lines()
        .collect::<Vec<_>>();
    let record = |number: usize, fixture_index| {
        let mut event: Value = serde_json::from_str(fixture[fixture_index]).unwrap();
        event["__CURSOR"] = json!(format!("cursor-{number}"));
        event["__REALTIME_TIMESTAMP"] = json!((NOW * 1_000_000).to_string());
        format!("{event}\n")
    };
    let burst = (0..512).map(|number| record(number, 0)).collect::<String>();
    let capped = &burst[..MAX_CAPTURE_BYTES];
    assert!(!capped.ends_with('\n'));
    let consumed = capped.lines().count() - 1;
    assert!(consumed > 128);
    let last_seen = consumed - 1;
    // Resume in the same microsecond. The previous cursor is still present,
    // followed by the partial record from page one and a second service.
    let mail = record(consumed + 1, 2);
    let next_page = format!("{}{}{mail}", record(last_seen, 0), record(consumed, 1));
    let mut truncated = output(0, capped, "");
    truncated.status = std::process::ExitStatus::from_raw(nix::libc::SIGKILL);
    let runner = FakeRunner::new([
        Ok(truncated),
        Ok(output(1, &next_page, "journal read failed")),
        Ok(output(0, &next_page, "")),
        Ok(output(0, &mail, "")),
    ]);
    let mut logs = logs::Logs::new(NOW);
    let (events, full) = logs.poll(&runner, NOW).await;
    assert!(full);
    assert_eq!(events.len(), consumed);
    assert!(events.iter().all(|event| event.source == Source::Ssh));
    assert_eq!(logs.poll(&runner, NOW).await, (Vec::new(), false));
    assert_eq!(
        logs.poll(&runner, NOW).await,
        (
            vec![
                logs::parse(fixture[1].as_bytes()).unwrap(),
                logs::parse(fixture[2].as_bytes()).unwrap()
            ],
            false
        ),
    );
    assert_eq!(logs.poll(&runner, NOW).await, (Vec::new(), false));

    let calls = runner.calls();
    assert!(calls[0].args.iter().any(|arg| arg == "--lines=all"));
    assert_eq!(calls[0].args.last().unwrap(), "--since=@2000");
    let resume = format!("--cursor=cursor-{last_seen}");
    for call in &calls[1..3] {
        assert_eq!(call.args.last().unwrap().to_str(), Some(resume.as_str()));
    }
    let final_cursor = format!("--cursor=cursor-{}", consumed + 1);
    assert_eq!(
        calls[3].args.last().unwrap().to_str(),
        Some(final_cursor.as_str())
    );
}

#[test]
fn full_tracker_evicts_the_least_recently_seen_and_counts_dovecot_attempts() {
    use std::net::Ipv4Addr;
    let mut tracker = Attempts::default();
    let tick = Instant::now();
    let event = |ip, count| Event {
        ip,
        source: Source::Dovecot,
        count,
    };
    let oldest = "203.0.113.1".parse().unwrap();
    let refreshed = "203.0.113.2".parse().unwrap();
    assert!(!tracker.record(event(refreshed, 5), tick));
    assert!(!tracker.record(event(oldest, 7), tick));
    for index in 0..4094 {
        let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + index);
        assert!(!tracker.record(event(ip.into(), 1), tick));
    }
    assert!(!tracker.record(event(refreshed, 1), tick));
    let newcomer = "203.0.113.3".parse().unwrap();
    assert!(!tracker.record(event(newcomer, 6), tick));
    let record = include_str!("fixtures/auth.jsonl").lines().nth(3).unwrap();
    let mut failure = logs::parse(record.as_bytes()).unwrap();
    failure.ip = newcomer;
    assert!(tracker.record(failure, tick));
    assert!(tracker.record(event(refreshed, 2), tick));
    assert!(!tracker.record(event(oldest, 1), tick));
}

#[test]
fn ftps_listener_rules_require_the_service_slice_and_limit_new_control_connections() {
    let state = State {
        config: Configuration {
            policy: policy(),
            ..Configuration::default()
        },
        ..preview()
    };
    let enabled = render(&state, NOW, Some(90), true);
    let closed = render(&state, NOW, Some(90), false);
    let jump = "tcp dport @ftp_ports jump ftps_listener";
    for chain in ["preview", "confirmed"] {
        let policy = enabled
            .batch
            .split_once(&format!("chain {chain} {{"))
            .unwrap()
            .1;
        let policy = policy.split_once("  }\n").unwrap().0;
        assert!(policy.find(&format!("@{chain}_deny4 drop")).unwrap() < policy.find(jump).unwrap());
        assert!(policy.find("@bans4 drop").unwrap() < policy.find(jump).unwrap());
        assert!(
            policy.find(jump).unwrap() < policy.find(&format!("@{chain}_allow4 accept")).unwrap()
        );
    }
    assert!(enabled.batch.contains("elements = { 21, 50000-50127 }"));
    let listener = enabled
        .batch
        .split_once("chain ftps_listener {\n")
        .unwrap()
        .1;
    let listener = listener.split_once("  }\n").unwrap().0;
    let continuing = "ct state established ct mark & 0x40000000 != 0 accept";
    assert!(listener.contains(continuing));
    for line in listener
        .lines()
        .filter(|line| line.ends_with("accept") && line.trim() != continuing)
    {
        assert!(line.contains("ct state new tcp flags & (fin | syn | rst | ack) == syn"));
        assert!(line.contains("socket cgroupv2 level 1 \"lpanelftp.slice\""));
        assert!(line.ends_with("ct mark set ct mark | 0x40000000 accept"));
    }
    assert!(listener.contains("tcp dport 50000-50127 ct state new"));
    assert!(listener.contains("add @ftps4 { ip saddr ct count 4 } ct mark set"));
    assert!(
        listener
            .contains("add @ftps6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count 4 } ct mark set")
    );
    assert!(listener.contains("ip saddr & 255.0.0.0 ct count 4"));
    assert!(
        closed
            .batch
            .contains("chain ftps_listener {\n    drop comment \"Lpanel FTPS closed\"")
    );
    assert!(!closed.batch.contains("socket cgroupv2"));
    assert_eq!(enabled.marker, closed.marker);
}

fn ftp_enabled_fixture(fs: &FsRoot) {
    let enabled = Path::new("/var/lib/lpanel-agent/ftp/enabled");
    fs.durable_private_directory(enabled.parent().unwrap())
        .unwrap();
    fs.write_atomic(enabled, b"1\n", 0o600, crate::site::agent_owner())
        .unwrap();
    std::fs::create_dir_all(fs.system_path("/run")).unwrap();
    let reserved = fs.system_path("/proc/sys/net/ipv4/ip_local_reserved_ports");
    std::fs::create_dir_all(reserved.parent().unwrap()).unwrap();
    std::fs::write(reserved, "21,50000-50127\n").unwrap();
}

#[tokio::test]
async fn boot_with_ftps_enabled_and_no_policy_restores_a_closed_listener_chain() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    ftp_enabled_fixture(&fs);
    assert!(load(&fs).is_none());
    let runner = FakeRunner::new([Ok(output(0, "", "")), Ok(output(0, "", ""))]);
    restore_at_boot(&fs, &runner, NOW).await.unwrap();
    for call in runner.calls() {
        let batch = std::str::from_utf8(call.stdin_bytes().unwrap()).unwrap();
        assert!(batch.contains("tcp dport @ftp_ports jump ftps_listener"));
        assert!(batch.contains("drop comment \"Lpanel FTPS closed\""));
        assert!(!batch.contains("socket cgroupv2"));
    }
}

#[tokio::test]
async fn changing_ftps_rules_preserves_the_live_preview_and_connection_counts() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    ftp_enabled_fixture(&fs);
    let existing = output(0, rules::ftp_verdict_marker(false), "");
    let runner = FakeRunner::new([
        Ok(existing),
        Ok(output(0, "", "")), // system.slice bind test
        Ok(output(0, "", "")), // user.slice bind test
        Ok(output(0, "", "")), // lpanel.slice bind test
        Ok(output(0, "", "")), // dedicated FTP slice starts
        Ok(output(0, "", "")), // validate
        Ok(output(0, "", "")), // apply
        Ok(output(0, rules::ftp_verdict_marker(true), "")),
    ]);
    refresh_ftp(&fs, &runner).await.unwrap();
    assert!(ftp_ports_open(&fs).unwrap());
    let calls = runner.calls();
    for (call, slice) in calls[1..4]
        .iter()
        .zip(["system.slice", "user.slice", "lpanel.slice"])
    {
        assert_eq!(call.program, "/usr/bin/systemd-run");
        assert!(call.args.iter().any(|value| value == slice));
        assert_eq!(call.args.last().unwrap(), "ftp-check-tenant-bind");
    }
    assert_eq!(calls[4].args, ["start", "lpanelftp.slice"]);
    let batch = std::str::from_utf8(calls[5].stdin_bytes().unwrap()).unwrap();
    assert!(batch.starts_with("flush chain inet lpanel_firewall ftps_listener\n"));
    assert!(!batch.contains("preview_lease"));
    assert!(!batch.contains("flush set"));
    assert_eq!(calls[6].stdin_bytes(), Some(batch.as_bytes()));

    fs.remove_file(Path::new("/var/lib/lpanel-agent/ftp/enabled"))
        .unwrap();
    let runner = FakeRunner::new([
        Ok(output(0, rules::ftp_verdict_marker(true), "")),
        Ok(output(0, "", "")),
        Ok(output(0, "", "")),
        Ok(output(0, rules::ftp_verdict_marker(false), "")),
    ]);
    refresh_ftp(&fs, &runner).await.unwrap();
    assert!(!ftp_ports_open(&fs).unwrap());
    let calls = runner.calls();
    let batch = std::str::from_utf8(calls[1].stdin_bytes().unwrap()).unwrap();
    assert_eq!(
        batch,
        "flush chain inet lpanel_firewall ftps_listener\nadd rule inet lpanel_firewall ftps_listener drop comment \"Lpanel FTPS closed\"\n"
    );
}

#[tokio::test]
async fn unsupported_socket_matching_keeps_ports_closed_and_reports_health() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(dir.path()).unwrap();
    ftp_enabled_fixture(&fs);
    let runner = FakeRunner::new([
        Ok(output(0, rules::ftp_verdict_marker(false), "")),
        Ok(output(0, "", "")),
        Ok(output(0, "", "")),
        Ok(output(0, "", "")),
        Ok(output(0, "", "")),
        Ok(output(1, "", "socket cgroupv2: Operation not supported")),
        Ok(output(0, "", "")),
        Ok(output(0, "", "")),
        Ok(output(0, rules::ftp_verdict_marker(false), "")),
    ]);
    assert_eq!(
        refresh_ftp(&fs, &runner).await.unwrap_err().to_string(),
        FTP_FIREWALL_MESSAGE
    );
    assert!(!ftp_ports_open(&fs).unwrap());
    assert_eq!(
        ftps_firewall_issue(&fs).unwrap().message,
        FTP_FIREWALL_MESSAGE
    );
    let calls = runner.calls();
    for command in &calls[6..8] {
        let batch = std::str::from_utf8(command.stdin_bytes().unwrap()).unwrap();
        assert!(batch.contains("drop comment"));
        assert!(!batch.contains("accept"));
    }
}

#[test]
fn dns_listener_allows_both_transports_on_the_serving_address_in_each_policy() {
    let mut state = preview();
    state.config.policy.enabled = true;
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("etc/lpanel")).unwrap();
    std::fs::write(
        root.path().join("etc/lpanel/lpanel.conf"),
        "LPANEL_PUBLIC_IP=180.191.125.148\nLPANEL_DNS_SERVING=true\nLPANEL_DNS_BOUND_ADDRESS=100.0.0.9\n",
    )
    .unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let address = dns_package::firewall_address(&fs).unwrap();
    let open = rules::render(&state, NOW, Some(90), false, address, &BTreeSet::new());
    assert!(
        open.batch
            .contains("ip daddr 100.0.0.9 meta l4proto { tcp, udp } th dport 53 accept")
    );
    assert!(!open.batch.contains("180.191.125.148"));
    assert_eq!(open.batch.matches("jump dns_listener").count(), 2);
    let closed = rules::render(&state, NOW, Some(90), false, None, &BTreeSet::new());
    assert!(closed.batch.contains("chain dns_listener {\n    return"));
    assert!(!closed.batch.contains("th dport 53 accept"));
}
