use std::{env, fs, io, net::SocketAddr, path::Path};

use axum::{Json, Router, extract::State, routing::get};
use serde::Serialize;
use tokio::net::TcpListener;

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
    if !env::args_os().skip(1).eq(["serve"]) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "usage: lpanel-node serve").into());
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
    let app = Router::new()
        .route("/health", get(health))
        .with_state(version);
    let listener = TcpListener::bind(listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
