"""Check the live Rspamd milter without passing a message to an MTA."""

import base64
from email.utils import formatdate
import socket
import struct
import sys
import time


def send(connection, packet):
    connection.sendall(struct.pack("!I", len(packet)) + packet)


def receive(stream):
    length = stream.read(4)
    if len(length) != 4:
        raise ValueError("incomplete milter reply")
    size, = struct.unpack("!I", length)
    if not 1 <= size <= 65536:
        raise ValueError("invalid milter reply length")
    packet = stream.read(size)
    if len(packet) != size:
        raise ValueError("incomplete milter reply")
    return packet


def signature(value):
    tags = {}
    for tag in value.rstrip().removesuffix(b";").split(b";"):
        name, equals, data = tag.strip().partition(b"=")
        if not equals or name in tags:
            raise ValueError("invalid DKIM tags from milter")
        tags[name] = data.strip()
    return tags


def scan(connection, login, sender):
    # Use the reserved domain without triggering the SMTP policy probe's rejection.
    recipient = b"dkim@lpanel-smtp-probe.invalid"
    with connection.makefile("rb") as stream:
        # Milter v6, including header modifications and no-reply callbacks.
        send(connection, b"O" + struct.pack("!III", 6, 0x1FF, 0xFFFFF))
        reply = receive(stream)
        if reply[:1] != b"O" or len(reply) != 13:
            raise ValueError("unexpected milter negotiation")
        version, actions, protocol = struct.unpack("!III", reply[1:])
        if version != 6 or not actions & 1 or protocol & 0x27F:
            raise ValueError("milter disabled required callbacks")
        events = (
            (b"Cprobe.invalid\0" + b"4" + struct.pack("!H", 2525) + b"192.0.2.1\0", 0x1000),
            (b"Hprobe.invalid\0", 0x2000),
            (b"DM{auth_authen}\0" + login + b"\0", None),
            (b"M<" + login + b">\0", 0x4000),
            (b"R<" + recipient + b">\0", 0x8000),
            (b"T", 0x10000),
            (b"LFrom\0" + sender + b"\0", 0x80),
            (b"LTo\0" + recipient + b"\0", 0x80),
            (b"LDate\0" + formatdate(usegmt=True).encode("ascii") + b"\0", 0x80),
            (b"LSubject\0Lpanel DKIM configuration check\0", 0x80),
            (b"N", 0x40000),
            (b"BLpanel DKIM configuration check.\r\n", 0x80000),
        )
        for packet, no_reply in events:
            send(connection, packet)
            if no_reply is not None and not protocol & no_reply and receive(stream) != b"c":
                raise ValueError("milter rejected probe callback")
        send(connection, b"E")
        signatures = []
        for _ in range(128):
            reply = receive(stream)
            if reply in (b"a", b"c"):
                send(connection, b"Q")
                return signatures
            if reply[:1] not in (b"h", b"i", b"m"):
                if reply == b"p":
                    continue
                raise ValueError("milter did not accept the probe")
            data = reply[1 if reply[:1] == b"h" else 5:]
            name, value, end = data.split(b"\0")
            if end:
                raise ValueError("invalid milter header")
            if name.lower() == b"dkim-signature":
                signatures.append(signature(value))
        raise ValueError("too many milter replies")


def verify(signatures, domain, selector):
    if selector is None:
        if any(tags.get(b"d", b"").lower() == domain for tags in signatures):
            raise ValueError("Rspamd still signs for the removed domain")
        return
    for tags in signatures:
        if tags.get(b"d", b"").lower() == domain and tags.get(b"s") == selector:
            signature_bytes = base64.b64decode(b"".join(tags.get(b"b", b"").split()), validate=True)
            body_hash = base64.b64decode(b"".join(tags.get(b"bh", b"").split()), validate=True)
            if tags.get(b"a") == b"rsa-sha256" and len(signature_bytes) == 256 and len(body_hash) == 32:
                return
    raise ValueError("Rspamd did not sign with the expected DKIM domain and selector")


def probe(path, domain, login, sender, selector=None):
    domain = domain.encode("ascii")
    login = login.encode("ascii")
    sender = sender.encode("ascii")
    selector = selector.encode("ascii") if selector is not None else None
    deadline = time.monotonic() + 8
    while True:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(3)
                connection.connect(path)
                verify(scan(connection, login, sender), domain, selector)
                return
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


if __name__ == "__main__":
    try:
        probe(*sys.argv[1:])
    except (OSError, ValueError) as error:
        sys.exit(str(error))
