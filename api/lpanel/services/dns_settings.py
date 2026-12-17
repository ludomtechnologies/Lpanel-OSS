from pathlib import Path

from pydantic import TypeAdapter

from lpanel.config import Settings
from lpanel.environment import read_environment_file

PANEL_CONFIG = Path("/etc/lpanel/lpanel.conf")
_BOOL = TypeAdapter(bool)


class DnsSettingsUnavailable(ValueError):
    pass


def live(settings: Settings) -> Settings:
    """Read the two DNS values the agent can change while the API is running."""
    try:
        values = read_environment_file(PANEL_CONFIG)
        enabled = _BOOL.validate_python(values.get("LPANEL_DNS_ENABLED", "false"))
    except FileNotFoundError:
        return settings
    except (OSError, ValueError):
        raise DnsSettingsUnavailable(
            "Authoritative DNS settings are temporarily unavailable."
        ) from None
    return settings.model_copy(
        update={
            "dns_enabled": enabled,
            "dns_nameservers": values.get("LPANEL_DNS_NAMESERVERS", ""),
        }
    )
