"""Run committed mail recovery before Postfix or Dovecot starts."""

import os
import stat
from pathlib import Path

journal = Path("/var/lib/lpanel-agent/transactions/mail.json")
try:
    mode = journal.lstat().st_mode
except FileNotFoundError:
    pass
else:
    if not stat.S_ISREG(mode):
        raise SystemExit("Invalid Lpanel mail publication journal.")
    agent = "/opt/lpanel/current/bin/lpanel-agent"
    os.execv(agent, [agent, "recover-mail-on-start"])
