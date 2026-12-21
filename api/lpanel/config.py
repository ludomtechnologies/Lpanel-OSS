from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_BRAND_NAME = "LUDOM PANEL"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LPANEL_")

    admin_domain: str = ""
    panel_domain: str = ""
    mail_host: str = ""
    mail_hosting: bool = False
    landing_domain: str = ""
    brand_name: str = DEFAULT_BRAND_NAME
    admin_email: str = ""
    public_ip: str = ""
    private_ips: str = ""
    dedicated_ips: str = ""
    role: Literal["panel", "node"] = "panel"
    web_stack: Literal["fpm", "ols"] = "fpm"
    mysql_provider: Literal["mariadb", "percona"] = "mariadb"
    db_url: str = "sqlite:////var/lib/lpanel/panel.db"
    agent_socket: Path = Path("/run/lpanel/agent.sock")
    api_listen: str = "127.0.0.1:8090"
    api_proxy_socket: Path | None = None
    ssl_renew_socket: Path | None = None
    maintenance: bool = False
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 25
    smtp_from: str = ""
    secret_key: SecretStr = SecretStr("")
    stripe_secret_key: SecretStr = SecretStr("")
    stripe_webhook_secret: SecretStr = SecretStr("")
    stripe_test_reconciliation_key: SecretStr = SecretStr("")
    stripe_live_reconciliation_key: SecretStr = SecretStr("")
    stripe_test_webhook_secret: SecretStr = SecretStr("")
    stripe_live_webhook_secret: SecretStr = SecretStr("")
    stripe_test_mode: bool = True
    paypal_client_id: str = ""
    paypal_client_secret: SecretStr = SecretStr("")
    paypal_webhook_id: str = ""
    paypal_product_id: str = ""
    billing_bank_instructions: str = Field(default="", max_length=2000)
    repo: str = "ludomtechnologies/Lpanel-OSS"
    update_channel: Literal["stable", "beta"] = "stable"
    auto_update: bool = True
    account_portal_domain: str = ""
    account_portal_upstream_api: str = "unix:/run/lpanel-account/api.sock"
    account_portal_upstream_web: str = "unix:/run/lpanel-account/web.sock"
    author_domain: str = ""
    account_url: str = ""
    server_fingerprint: str = ""
    license_key: SecretStr = SecretStr("")
    license_token_file: Path = Path("/etc/lpanel/license.token")
    license_dev: str = "0"
    dns_enabled: bool = False
    dns_serving: bool = False
    dnssec_enabled: bool = False
    dns_nameservers: str = ""
    dns_cluster_nodes: str = ""
    dns_cluster_signed: bool = False
    dns_ipv4: str = ""
    dns_ipv6: str = ""
    node_pki: Path = Path("/etc/lpanel/pki")
    monitoring_alert_percent: int = Field(default=90, ge=5, le=100)
