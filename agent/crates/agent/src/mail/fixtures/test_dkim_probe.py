"""Exercise the DKIM probe with a local milter fixture."""

import base64
import pathlib
import socket
import struct
import sys
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import dkim_probe


DOMAIN = b"customer.example"
LOGIN = b"mailbox@another-domain.example"
ALIAS = b"alias@customer.example"
SELECTOR = b"lp0123456789abcdef0123"
OTHER = b"lp0123456789abcdef0124"


def signed(domain=DOMAIN, selector=SELECTOR):
    signature = base64.b64encode(bytes(256))
    body_hash = base64.b64encode(bytes(32))
    value = b"; ".join((b"v=1", b"a=rsa-sha256", b"d=" + domain, b"s=" + selector,
                        b"bh=" + body_hash, b"b=" + signature))
    return b"DKIM-Signature\0" + value + b"\0"


class ProbeTest(unittest.TestCase):
    def scan(self, *responses):
        client, server = socket.socketpair()
        client.settimeout(1)
        server.settimeout(1)
        events = []

        def respond():
            with server, server.makefile("rb") as stream:
                events.append(dkim_probe.receive(stream))
                # Rspamd advertises no replies until end-of-message.
                dkim_probe.send(server, b"O" + struct.pack("!III", 6, 1, 0xFF080))
                while True:
                    packet = dkim_probe.receive(stream)
                    events.append(packet)
                    if packet == b"E":
                        break
                for response in responses:
                    dkim_probe.send(server, response)
                if responses[-1] in (b"a", b"c"):
                    dkim_probe.receive(stream)

        thread = threading.Thread(target=respond)
        thread.start()
        try:
            with client:
                return dkim_probe.scan(client, LOGIN, ALIAS)
        finally:
            thread.join()
            self.assertIn(b"DM{auth_authen}\0" + LOGIN + b"\0", events)
            self.assertIn(b"M<" + LOGIN + b">\0", events)
            self.assertIn(b"LFrom\0" + ALIAS + b"\0", events)
            self.assertIn(b"R<dkim@lpanel-smtp-probe.invalid>\0", events)
            self.assertNotIn(b"DKIM-Signature", b"".join(events))

    def test_accepts_inserted_signature_with_exact_domain_and_selector(self):
        tags = self.scan(b"i\0\0\0\x01" + signed(), b"a")
        dkim_probe.verify(tags, DOMAIN, SELECTOR)
        with self.assertRaisesRegex(ValueError, "still signs"):
            dkim_probe.verify(tags, DOMAIN, None)

    def test_rejects_missing_wrong_or_incomplete_signatures(self):
        for response in (
            (),
            (b"h" + signed(domain=b"other.example"),),
            (b"h" + signed(selector=OTHER),),
            (b"hDKIM-Signature\0d=" + DOMAIN + b"; s=" + SELECTOR + b"\0",),
        ):
            with self.subTest(response=response):
                with self.assertRaisesRegex(ValueError, "did not sign"):
                    dkim_probe.verify(self.scan(*response, b"a"), DOMAIN, SELECTOR)
        dkim_probe.verify(self.scan(b"a"), DOMAIN, None)

    def test_rejects_milter_failure_even_after_a_signature(self):
        with self.assertRaisesRegex(ValueError, "did not accept"):
            self.scan(b"h" + signed(), b"t")


if __name__ == "__main__":
    unittest.main()
