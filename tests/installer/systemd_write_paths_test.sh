#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$root/packaging/systemd" <<'PY'
from collections import defaultdict
from pathlib import Path
import shlex
import sys

# systemd provisions the API socket directory through RuntimeDirectory.
requirements = {
    "/opt/lpanel/current/venv/bin/lpanel serve": (
        {"/var/lib/lpanel", "/var/log/lpanel"}, {"lpanel-api"}, set()
    ),
    "/opt/lpanel/current/bin/lpanel-agent cleanup-phpmyadmin-logins": (
        {"/var/lib/lpanel-agent/databases"}, set(), {"lpanel-agent/databases"}
    ),
    # The timer records the panel audit in SQLite and delegates renewal to the agent.
    "/opt/lpanel/current/venv/bin/lpanel ssl renew": ({"/var/lib/lpanel"}, set(), set()),
    "/usr/sbin/logrotate --state /var/lib/lpanel-site-logrotate/status /opt/lpanel/current/packaging/logrotate/site-errors.conf": (
        {"-/var/log/nginx/domains"}, set(), {"lpanel-site-logrotate"}
    ),
}
checked = set()
for unit in Path(sys.argv[1]).rglob("lpanel-*.service"):
    service = defaultdict(list)
    section = None
    for line in unit.read_text().splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[Service]" and line and not line.startswith(("#", ";")):
            key, value = line.split("=", 1)
            service[key.strip()].append(value.strip())
    if service["ProtectSystem"][-1:] != ["strict"]:
        continue
    command, = service["ExecStart"]
    assert command in requirements, f"{unit.name}: review write paths for {command}"
    actual = tuple(
        {value for entry in service[directive] for value in shlex.split(entry)}
        for directive in ("ReadWritePaths", "RuntimeDirectory", "StateDirectory")
    )
    assert actual == requirements[command], f"{unit.name}: unexpected write paths {actual}"
    if service["StateDirectory"]:
        assert service["StateDirectoryMode"] == ["0700"], f"{unit.name}: journal must be private"
    checked.add(command)
assert checked == requirements.keys(), "a service lost its strict filesystem sandbox"
PY
