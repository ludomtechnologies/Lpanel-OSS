use lpanel_proto::validate::app_store::App;

pub(super) struct Entry {
    pub label: &'static str,
    pub version: &'static str,
    pub repository: &'static str,
    pub digest: &'static str,
    pub port: u16,
    pub volume: &'static str,
}

pub(super) fn entry(app: App) -> Entry {
    // Manifest indexes from the upstream repositories, covering linux/amd64 and linux/arm64.
    match app {
        App::N8n => Entry {
            label: "n8n",
            version: "stable",
            repository: "docker.io/n8nio/n8n",
            digest: "e58f2e66fe8f22ddc13445a3eb7bdbb9417e68fb24565fd680b1db87767ede04",
            port: 5678,
            volume: "/home/node/.n8n",
        },
        App::Ghost => Entry {
            label: "Ghost",
            version: "6.85.0",
            repository: "docker.io/library/ghost",
            digest: "da2b390ea846189117828a85531ce9720ae25823e179815c1e2dbe6241945ceb",
            port: 2368,
            volume: "/var/lib/ghost/content",
        },
        App::UptimeKuma => Entry {
            label: "Uptime Kuma",
            version: "2",
            repository: "docker.io/louislam/uptime-kuma",
            digest: "d4cc60d8f4f2b103425ae4206ddbb2f2cc8f01b3280c7b9f9b4f1a5dc9eb279e",
            port: 3001,
            volume: "/app/data",
        },
    }
}

impl Entry {
    pub fn image(&self) -> String {
        format!("{}@sha256:{}", self.repository, self.digest)
    }
}

pub(super) fn environment(app: App, domain: &str) -> Vec<String> {
    let public_url = format!("https://{domain}");
    match app {
        App::N8n => vec![
            "N8N_LISTEN_ADDRESS=127.0.0.1".into(),
            "N8N_PROTOCOL=https".into(),
            "N8N_PROXY_HOPS=1".into(),
            format!("N8N_HOST={domain}"),
            format!("N8N_EDITOR_BASE_URL={public_url}"),
            format!("WEBHOOK_URL={public_url}/"),
        ],
        App::Ghost => vec![
            format!("url={public_url}"),
            "server__host=127.0.0.1".into(),
            "database__client=sqlite3".into(),
            "database__connection__filename=/var/lib/ghost/content/data/ghost.db".into(),
            "database__useNullAsDefault=true".into(),
        ],
        App::UptimeKuma => vec![
            "UPTIME_KUMA_HOST=127.0.0.1".into(),
            "UPTIME_KUMA_DB_TYPE=sqlite".into(),
            "UPTIME_KUMA_ENABLE_EMBEDDED_MARIADB=0".into(),
        ],
    }
}
