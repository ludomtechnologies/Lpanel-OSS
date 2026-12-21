"""Exercise the SMTP proof with a fake listener transcript."""

import runpy
import smtplib
import subprocess
import tempfile
import sys
import time
from pathlib import Path
from unittest.mock import patch


BANNER = b"mail.example.net ESMTP Postfix (Lpanel policy)"
ADDRESS = "probe@lpanel-smtp-probe.invalid"
KEY = "b" * 32
PROBE = runpy.run_path(sys.argv[1], init_globals={"PROBE_KEY": KEY})["probe"]


class Listener:
    def __init__(self, greeting=BANNER, replies=()):
        self.greeting = greeting
        self.replies = iter(replies)
        self.messages = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def connect(self, address, port):
        assert (address, port) == ("127.0.0.1", 25)
        return 220, self.greeting

    def ehlo(self):
        return 250, b"OK"

    def mail(self, sender):
        assert sender == ""
        return 250, b"OK"

    def rcpt(self, address):
        assert address == ADDRESS
        return 250, b"OK"

    def data(self, message):
        assert f"To: <{ADDRESS}>\r\n" in message
        assert f"X-Lpanel-Policy-Probe: {KEY}:" + "n" * 32 + "\r\n" in message
        self.messages.append(message)
        return next(self.replies, (250, b"queued"))


def reply(account_map, action, nonce="n" * 32):
    return 451, f"4.7.1 Lpanel SMTP probe policy {account_map} {nonce} {action}".encode()


def check(listener, *args, success=True):
    counter = iter(range(0, 100, 2))
    with (
        patch.object(smtplib, "SMTP", return_value=listener),
        patch.object(time, "monotonic", side_effect=lambda: next(counter)),
        patch.object(time, "sleep"),
        patch("secrets.token_hex", return_value="n" * 32),
    ):
        try:
            PROBE(BANNER.decode(), *args)
        except ValueError:
            assert not success
        else:
            assert success


check(Listener())
check(Listener(greeting=b"old Postfix generation"), success=False)
check(Listener(replies=[reply("unrated", "scanned")]), ADDRESS, "policy", "unrated")
rated = Listener(replies=[reply("map", "charged"), reply("map", "limited")])
check(rated, ADDRESS, "policy", "map")
assert len(rated.messages) == 2
for replies in (
    [],
    [(451, b"4.7.1 Milter unavailable")],
    [reply("old-map", "charged"), reply("old-map", "limited")],
    [reply("map", "charged"), reply("map", "charged")],
    [reply("map", "charged"), reply("map", "limited", "old-nonce")],
):
    check(Listener(replies=replies), ADDRESS, "policy", "map", success=False)

VALIDATE = runpy.run_path(sys.argv[2])["validate"]
real_temporary_directory = tempfile.TemporaryDirectory
for failing in (None, "check", "configtest", "master.cf"):
    calls = []

    def run(*command, output=False):
        calls.append(command)
        if failing is not None and failing in command:
            raise subprocess.CalledProcessError(1, command)
        if command[1:] == ("-M",):
            return "smtp inet n - y - - smtpd\nsubmission inet n - y - - smtpd\n"
        if command[1:] == ("-P",):
            service = "smtp" if failing == "master.cf" else "submission"
            return f"{service}/inet/smtpd_milters = \n"
        if command[1:2] == ("-xh",):
            return "inline:{lpanel-smtp-probe.invalid=discard: probe@lpanel-smtp-probe.invalid=discard:}"
        if command[1:2] == ("-q",):
            return "discard:\n"
        return ""

    def copy(root, live, changes, kind="smtp-next"):
        calls.append(("stage", live))
        assert root != live
        assert kind == "smtp-next"
        assert ("write", Path("/etc/postfix/main.cf")) in changes
        assert ("remove", Path("/etc/rspamd/override.d/redis.conf")) in changes

    with (
        patch.dict(VALIDATE.__globals__, {"run": run, "copy_config": copy}),
        patch.object(tempfile, "TemporaryDirectory", lambda prefix, dir: real_temporary_directory(prefix=prefix)),
    ):
        try:
            VALIDATE("scanner", "write", "/etc/postfix/main.cf", "remove", "/etc/rspamd/override.d/redis.conf")
        except (subprocess.CalledProcessError, ValueError):
            assert failing is not None
        else:
            assert failing is None
        assert calls[:2] == [("stage", Path("/etc/postfix")), ("stage", Path("/etc/rspamd"))]
        assert calls[-2:] == [
            ("/usr/bin/umount", Path("/etc/rspamd")),
            ("/usr/bin/umount", Path("/etc/postfix")),
        ]
        if failing == "check":
            assert not any("configtest" in args for args in calls)
        if failing == "master.cf":
            assert ("/usr/sbin/postfix", "check") not in calls

scanner = Path("/etc/rspamd")
dkim = scanner / "override.d/dkim_signing.conf"
calls = []


def copy_dkim(root, live, changes, kind):
    assert live == scanner and kind == "next"
    assert changes == [("remove", dkim)]
    calls.append(("stage", live))


with (
    patch.dict(VALIDATE.__globals__, {"run": run, "copy_config": copy_dkim}),
    patch.object(tempfile, "TemporaryDirectory", lambda prefix, dir: real_temporary_directory(prefix=prefix)),
):
    VALIDATE("dkim", "remove", str(dkim))
assert calls == [
    ("stage", scanner),
    ("/usr/sbin/runuser", "-u", "_rspamd", "--", "/usr/bin/rspamadm", "configtest", "-s"),
    ("/usr/bin/umount", scanner),
]

calls.clear()
with (
    patch.dict(VALIDATE.__globals__, {"run": run, "copy_config": copy}),
    patch.object(tempfile, "TemporaryDirectory", lambda prefix, dir: real_temporary_directory(prefix=prefix)),
):
    failing = None
    VALIDATE("postfix-rspamd", "write", "/etc/postfix/main.cf", "remove", "/etc/rspamd/override.d/redis.conf")
assert ("/usr/sbin/postfix", "check") in calls
assert ("/usr/sbin/runuser", "-u", "_rspamd", "--", "/usr/bin/rspamadm", "configtest", "-s") in calls
