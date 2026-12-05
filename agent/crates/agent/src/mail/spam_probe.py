"""Verify the policy through the actual local Postfix SMTP listener."""

import secrets
import smtplib
import sys
import time


def submit(client, recipient, policy, account_map, nonce, result):
    if client.mail("")[0] != 250 or client.rcpt(recipient)[0] != 250:
        return False
    code, reply = client.data(
        f"From: <{recipient}>\r\nTo: <{recipient}>\r\n"
        f"Subject: Lpanel SMTP policy check\r\nX-Lpanel-Policy-Probe: {PROBE_KEY}:{nonce}\r\n"
        "\r\nLocal scanner check.\r\n"
    )
    marker = f"Lpanel SMTP probe {policy} {account_map} {nonce} {result}".encode("ascii")
    # Postfix relays Rspamd's custom temporary rejection with an enhanced code.
    return 400 <= code < 500 and reply.partition(b" ")[2] == marker


def probe(banner, recipient=None, policy=None, account_map=None):
    # A graceful Postfix reload and Rspamd's file watcher are asynchronous.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with smtplib.SMTP(local_hostname="localhost", timeout=3) as client:
                if client.connect("127.0.0.1", 25) == (220, banner.encode("ascii")) and client.ehlo()[0] == 250:
                    if recipient is None:
                        return
                    nonce = secrets.token_hex(16)
                    first = "scanned" if account_map == "unrated" else "charged"
                    if submit(client, recipient, policy, account_map, nonce, first) and (
                        first == "scanned" or submit(client, recipient, policy, account_map, nonce, "limited")
                    ):
                        return
        except (OSError, smtplib.SMTPException):
            pass
        time.sleep(0.1)
    raise ValueError("Postfix did not return the expected live SMTP policy result")


if __name__ == "__main__":
    try:
        probe(*sys.argv[1:])
    except (OSError, ValueError) as error:
        sys.exit(str(error))
