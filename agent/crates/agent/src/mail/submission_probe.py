"""Verify TLS, SASL and the candidate submission decision on both live ports."""

import json
import os
from pathlib import Path
import secrets
import smtplib
import socket
import ssl
import sys
import time


PORTS = (587, 465)
PROBE_RECIPIENT = "postmaster@[127.0.0.1]"


def connect(port, timeout):
    # The hosted-app relay never assigns 127.255/16 to an account.
    # Rotate the source without exempting any loopback address from anvil.
    source = f"127.255.{secrets.randbelow(256)}.{secrets.randbelow(256)}"
    return socket.create_connection(("127.0.0.1", port), timeout, (source, 0))


class LoopbackSMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        return connect(port, timeout)


class LoopbackSMTPS(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        return self.context.wrap_socket(
            connect(port, timeout),
            server_hostname=host,
        )


def listeners(path):
    with open(path, encoding="ascii") as sockets:
        next(sockets)
        for line in sockets:
            _, local, _, state, *_ = line.split()
            if state == "0A":
                yield local


def listener_owners():
    """Compare kernel listeners with the managed Postfix master's descriptors."""
    sockets = {}
    for family in ("tcp", "tcp6"):
        try:
            with open(f"/proc/net/{family}", encoding="ascii") as table:
                next(table)
                for line in table:
                    fields = line.split()
                    local = fields[1]
                    port = int(local.rsplit(":", 1)[1], 16)
                    if fields[3] == "0A" and port in PORTS:
                        sockets[fields[9]] = (family, local, port)
        except FileNotFoundError:
            if family != "tcp6":
                raise
    if not sockets:
        return {}
    try:
        master = Path("/var/spool/postfix/pid/master.pid").read_text().split()[0]
        if not master.isascii() or not master.isdecimal():
            raise ValueError("Invalid Postfix master PID")
        if os.readlink(f"/proc/{master}/exe") not in {
            "/usr/lib/postfix/sbin/master",
            "/usr/libexec/postfix/master",
        }:
            master = None
    except (FileNotFoundError, IndexError, ProcessLookupError):
        master = None

    owners = {}
    processes = [master] if master else []
    processes.extend(pid for pid in os.listdir("/proc") if pid.isdecimal() and pid != master)
    for pid in processes:
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    target = os.readlink(f"/proc/{pid}/fd/{fd}")
                except FileNotFoundError:
                    continue
                inode = target.removeprefix("socket:[").removesuffix("]")
                if inode in sockets:
                    owners.setdefault(inode, "postfix" if pid == master else f"{pid}:{inode}")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if owners.keys() == sockets.keys():
            break
    result = {}
    for inode, (family, local, port) in sockets.items():
        name = f"{port} ({family} {local})"
        owner = owners.get(inode, f"unknown:{inode}")
        # Preserve conflicts even with SO_REUSEPORT.
        if name in result:
            name += f" [{inode}]"
        result[name] = owner
    return result


def verify_closed():
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            if any(
                int(local.rsplit(":", 1)[1], 16) in PORTS for local in listeners(path)
            ):
                raise ValueError("An SMTP submission port is still listening")
        except FileNotFoundError:
            if path != "/proc/net/tcp6":
                raise


def verify_bindings():
    # A reload can leave Postfix bound to loopback when inet_interfaces changed.
    # Verify that the listeners also accept connections on public interfaces.
    pending = {f"00000000:{port:04X}" for port in PORTS}
    if not pending.issubset(listeners("/proc/net/tcp")):
        raise ValueError("SMTP submission is not listening on all IPv4 interfaces")


def verify(
    host,
    generation=None,
    login="probe@lpanel-list.invalid",
    password=None,
    banner=None,
    scanner=None,
):
    verify_bindings()
    context = ssl.create_default_context()
    for port in PORTS:
        client = (
            LoopbackSMTP(local_hostname=host, timeout=2)
            if port == 587
            else LoopbackSMTPS(local_hostname=host, timeout=2, context=context)
        )
        with client:
            # Keep the certificate name for both the implicit and STARTTLS handshakes.
            client._host = host
            code, greeting = client.connect(host, port)
            if code != 220 or banner is not None and greeting != banner.encode("ascii"):
                raise ValueError(
                    "Submission returned an unexpected SMTP policy greeting"
                )
            client.ehlo()
            if port == 587:
                if client.has_extn("auth") or client.mail(login)[0] != 530:
                    raise ValueError("Submission allowed an operation before STARTTLS")
                client.starttls(context=context)
                client.ehlo()
            if not {"PLAIN", "LOGIN"}.intersection(
                client.esmtp_features.get("auth", "").upper().split()
            ):
                raise ValueError("Submission did not advertise Dovecot SASL")
            code, _ = client.mail(login)
            if code == 250:
                code, _ = client.rcpt(PROBE_RECIPIENT)
            if not 500 <= code < 600:
                raise ValueError("Submission did not reject unauthenticated delivery")
            if generation is None:
                continue
            if client.rset()[0] != 250 or client.login(login, password)[0] != 235:
                raise ValueError(
                    "Submission did not authenticate the verification identity"
                )
            if client.mail(login)[0] != 250:
                raise ValueError(
                    "Submission did not accept the authenticated envelope sender"
                )
            if client.rcpt(PROBE_RECIPIENT)[0] != 250:
                raise ValueError("Submission did not accept the local probe recipient")
            result = client.data(
                f"From: {login}\r\nSubject: Lpanel submission probe\r\n\r\nProbe\r\n"
            )
            if result != (
                554,
                f"5.7.1 Lpanel submission probe {generation}".encode("ascii"),
            ):
                raise ValueError(
                    "Submission did not verify the candidate policy at end of data"
                )
            if scanner is not None:
                recipient, revision, account_map, key = scanner
                nonce = secrets.token_hex(16)
                if client.mail(login)[0] != 250 or client.rcpt(recipient)[0] != 250:
                    raise ValueError(
                        "Submission did not accept the scanner probe recipient"
                    )
                code, reply = client.data(
                    f"From: {login}\r\nTo: {recipient}\r\n"
                    f"X-Lpanel-Policy-Probe: {key}:{nonce}\r\n"
                    "Subject: Lpanel submission scanner check\r\n\r\nProbe\r\n"
                )
                outcome = "scanned" if account_map == "unrated" else "charged"
                marker = f"Lpanel SMTP probe {revision} {account_map} {nonce} {outcome}"
                if not 400 <= code < 500 or reply.partition(b" ")[2] != marker.encode(
                    "ascii"
                ):
                    raise ValueError(
                        "Submission did not verify the live scanner policy"
                    )


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["--listeners"]:
        print(json.dumps(listener_owners()))
        sys.exit(0)
    if args == ["--closed"]:
        args = []
        check = verify_closed
    elif len(args) in (3, 4, 7):
        host, generation, login, *extra = args
        password, _, key = sys.stdin.read(99).partition("\n")
        if len(password) != 64:
            sys.exit("Missing SMTP submission verification credential")
        banner = extra[0] if extra else None
        scanner = (*extra[1:], key) if len(extra) == 4 else None
        if scanner and len(key) != 32:
            sys.exit("Missing SMTP scanner verification credential")
        args = [host, generation, login, password, banner, scanner]
        check = verify
    else:
        sys.exit("Invalid SMTP submission verification arguments")
    deadline = time.monotonic() + 2
    while True:
        try:
            check(*args)
            break
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                sys.exit("Could not verify SMTP submission on both ports")
            time.sleep(0.05)
