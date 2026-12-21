"""Validate staged mail files in a private mount namespace."""

import os
from pathlib import Path
from pwd import getpwnam
import shutil
import socket
import subprocess
import sys
import tempfile


POLICY_OVERRIDES = {
    "smtpd_banner",
    "smtpd_milters",
    "smtpd_milter_maps",
    "milter_protocol",
    "milter_default_action",
    "smtpd_helo_required",
    "smtpd_helo_restrictions",
    "smtpd_sender_restrictions",
    "smtpd_recipient_restrictions",
    "virtual_mailbox_domains",
    "virtual_mailbox_maps",
    "transport_maps",
    "receive_override_options",
    "cleanup_service_name",
}
RSPAMD_CONFIGTEST = (
    "/usr/sbin/runuser", "-u", "_rspamd", "--", "/usr/bin/rspamadm", "configtest", "-s",
)


def run(*argv, output=False):
    result = subprocess.run(argv, check=True, text=True, capture_output=output)
    return result.stdout


def bind(source, target):
    run("/usr/bin/mount", "--bind", source, target)


def copy_file(source, destination):
    shutil.copy2(source, destination, follow_symlinks=False)
    stat = os.stat(source, follow_symlinks=False)
    os.chown(destination, stat.st_uid, stat.st_gid, follow_symlinks=False)
    return destination


def copy_config(root, live, changes, kind="smtp-next"):
    candidate = root / live.name
    shutil.copytree(
        live,
        candidate,
        symlinks=True,
        copy_function=copy_file,
        ignore=shutil.ignore_patterns(f".lpanel-mail-{kind}-*"),
    )
    for operation, file in changes:
        if not file.is_relative_to(live):
            continue
        target = candidate / file.relative_to(live)
        target.unlink(missing_ok=True)
        if operation == "write":
            staged = file.with_name(f".lpanel-mail-{kind}-{file.name}")
            copy_file(staged, target)
            if file.is_relative_to("/etc/rspamd/lpanel-dkim"):
                # The live candidate stays root-only until the journal applies it.
                os.chown(target, 0, getpwnam("_rspamd").pw_gid)
                target.chmod(0o640)
        elif operation != "remove":
            raise ValueError("unknown SMTP validation operation")
    bind(candidate, live)
    return candidate


def smtp_service_names(entries):
    names = {"smtpd/pass"}
    for line in entries.splitlines():
        port, kind, *_ = line.split()
        if kind != "inet":
            continue
        port = port.rsplit(":", 1)[-1]
        try:
            number = int(port) if port.isdigit() else socket.getservbyname(port, "tcp")
        except OSError:
            continue
        if number == 25:
            service = line.split()[0]
            names.add(f"{service}/inet")
    return names


def validate(mode, *arguments):
    changes = [
        (operation, Path(file))
        for operation, file in zip(arguments[::2], arguments[1::2], strict=True)
    ]
    with tempfile.TemporaryDirectory(prefix="smtp-check-", dir="/run") as directory:
        root = Path(directory)
        root.chmod(0o711)
        postfix = Path("/etc/postfix")
        scanner = Path("/etc/rspamd")
        if mode != "dkim":
            copy_config(root, postfix, changes)
        validate_rspamd = mode in ("scanner", "dkim", "postfix-rspamd")
        if validate_rspamd:
            # Rspamd sees the candidate through the private bind mount.
            # The source remains inaccessible if validation is interrupted.
            private = root / "private"
            private.mkdir(mode=0o700)
            copy_config(private, scanner, changes, "next" if mode == "dkim" else "smtp-next")
        try:
            if mode == "dkim":
                run(*RSPAMD_CONFIGTEST)
                return
            services = smtp_service_names(run("/usr/sbin/postconf", "-M", output=True))
            for line in run("/usr/sbin/postconf", "-P", output=True).splitlines():
                key = line.split("=", 1)[0].strip()
                service, _, parameter = key.rpartition("/")
                if service in services and parameter in POLICY_OVERRIDES:
                    raise ValueError(f"Postfix master.cf overrides SMTP policy: {key}")
            if mode == "scanner":
                run("/usr/sbin/postconf", "-M", "discard/unix", output=True)
                for parameter, key in (
                    ("virtual_mailbox_domains", "lpanel-smtp-probe.invalid"),
                    ("virtual_mailbox_maps", "probe@lpanel-smtp-probe.invalid"),
                    ("transport_maps", "probe@lpanel-smtp-probe.invalid"),
                ):
                    effective = run("/usr/sbin/postconf", "-xh", parameter, output=True)
                    expected = f"{key}=discard:"
                    if expected not in effective:
                        raise ValueError(f"SMTP policy probe missing from {parameter}")
                route = run(
                    "/usr/sbin/postmap", "-q", "probe@lpanel-smtp-probe.invalid",
                    "inline:{probe@lpanel-smtp-probe.invalid=discard:}", output=True,
                )
                if route.strip() != "discard:":
                    raise ValueError("Postfix could not resolve the probe discard route")
            # postfix check calls postsuper and creates missing directories.
            # Give those commands empty, disposable queue and data directories.
            queue = root / "queue"
            data = root / "data"
            queue.mkdir()
            data.mkdir()
            run(
                "/usr/sbin/postconf", "-e", f"queue_directory = {queue}",
                f"data_directory = {data}", "multi_instance_directories =",
                "non_bdb_migration_level = no",
            )
            run("/usr/sbin/postfix", "check")
            if validate_rspamd:
                run(*RSPAMD_CONFIGTEST)
        finally:
            if validate_rspamd:
                run("/usr/bin/umount", scanner)
            if mode != "dkim":
                run("/usr/bin/umount", postfix)


if __name__ == "__main__":
    try:
        validate(*sys.argv[1:])
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
