"""Recover interrupted mail changes before a daemon loads their files."""

import os
import stat
from pathlib import Path

directory = Path("/var/lib/lpanel-agent/transactions")
for name, action in (
    ("smtp-policy.json", "recover-smtp-policy-on-start"),
    ("mail.json", "recover-mail-on-start"),
):
    try:
        mode = (directory / name).lstat().st_mode
    except FileNotFoundError:
        continue
    if not stat.S_ISREG(mode):
        raise SystemExit("Invalid Lpanel mail recovery journal.")
    agent = "/opt/lpanel/current/bin/lpanel-agent"
    os.execv(agent, [agent, action])
