"""Recover interrupted mail changes before a daemon loads their files."""

import stat
import subprocess
from pathlib import Path

directory = Path("/var/lib/lpanel-agent/transactions")
agent = "/opt/lpanel/current/bin/lpanel-agent"
for names, action in (
    (("mail-credentials.json", "mail.json"), "recover-mail-on-start"),
    (("smtp-policy.json",), "recover-smtp-policy-on-start"),
):
    pending = False
    for name in names:
        try:
            mode = (directory / name).lstat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(mode):
            raise SystemExit("Invalid Lpanel mail recovery journal.")
        pending = True
    if pending:
        result = subprocess.run([agent, action], check=False)
        if result.returncode:
            raise SystemExit(result.returncode)
