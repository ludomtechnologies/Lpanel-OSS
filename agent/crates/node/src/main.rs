use std::{env, fs, future::IntoFuture, io, net::SocketAddr, path::Path, path::PathBuf};

use axum::{Json, Router, extract::State, routing::get};
use lpanel_agent::{fs_root::FsRoot, monitoring};
use serde::Serialize;
use tokio::net::TcpListener;

mod heartbeat;

const VERSION_FILE: &str = "/opt/lpanel/current/VERSION";
const HEALTH_LISTEN: &str = "127.0.0.1:743";

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: String,
}

fn read_version(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(mut version) => {
            if version.ends_with('\n') {
                version.pop();
            }
            Ok(version)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok("dev".to_owned()),
        Err(error) => Err(error),
    }
}

async fn health(State(version): State<String>) -> Json<Health> {
    Json(Health {
        status: "ok",
        version,
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["serve"] => {}
        ["dns-expire", mode @ ("live" | "offline")] => {
            lpanel_agent::DnsReplicaService::expire_from_env(*mode == "offline")
                .await
                .map_err(|error| io::Error::other(error.message))?;
            return Ok(());
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: lpanel-node serve | dns-expire live|offline",
            )
            .into());
        }
    }

    let listen: SocketAddr = match env::var("LPANEL_NODE_HEALTH_LISTEN") {
        Ok(value) if value == "127.0.0.1:7444" => HEALTH_LISTEN.parse()?,
        Ok(value) => value.parse()?,
        Err(env::VarError::NotPresent) => HEALTH_LISTEN.parse()?,
        Err(error) => return Err(error.into()),
    };
    if !listen.ip().is_loopback() || !(1..1024).contains(&listen.port()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LPANEL_NODE_HEALTH_LISTEN must be a loopback address with a privileged port",
        )
        .into());
    }

    let version = read_version(Path::new(VERSION_FILE))?;
    let local = Router::new()
        .route("/health", get(health))
        .with_state(version.clone());
    let listener = TcpListener::bind(listen).await?;
    match env::var("LPANEL_NODE_LISTEN") {
        Ok(address) => {
            let pki = env::var_os("LPANEL_NODE_PKI")
                .map_or_else(|| PathBuf::from("/etc/lpanel/pki"), PathBuf::from);
            let tls = heartbeat::load_tls(&pki)?;
            let remote = TcpListener::bind(address.parse::<SocketAddr>()?).await?;
            let dns = lpanel_agent::DnsReplicaService::from_env()?;
            let metrics = monitoring::Latest::default();
            let sampler = tokio::spawn(monitoring::sample(FsRoot::from_env()?, metrics.clone()));
            let result = tokio::try_join!(
                axum::serve(listener, local).into_future(),
                heartbeat::serve(remote, tls, version, dns, metrics),
            );
            sampler.abort();
            result?;
        }
        Err(env::VarError::NotPresent) => axum::serve(listener, local).await?,
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
