# End-to-end tests

Full-system tests live here and require a Debian or Ubuntu VM with systemd.

## Licensing and installer activation

Use these commands from the repository root to run the contract and normalization tests.

```bash
uv run --project api pytest api/tests/test_account_portal.py
bash tests/installer/normalization_test.sh
```

The contract tests create fresh in-memory portal state and signing keys for
each case. They load the clock, license, binding and rate counters from the
shared fixtures. For the cross-repo comparison, keep `Lpanel-Account` next to
this checkout or set `LPANEL_ACCOUNT_CHECKOUT` to its path.

To run the fake HTTPS portal by itself, use a temporary test release
directory for the verification key.

```bash
test_dir="$(mktemp -d)"
mkdir -p "$test_dir/release/packaging/license-keys"
openssl req -x509 -newkey rsa:2048 -noenc -days 1 \
  -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$test_dir/tls.key" -out "$test_dir/tls.pem"
uv run --project api python tests/fakes/account_portal.py \
  --ssl-certfile "$test_dir/tls.pem" --ssl-keyfile "$test_dir/tls.key" \
  --public-key "$test_dir/release/packaging/license-keys/test-portal.pem"
```

The fake listens on `https://127.0.0.1:8443` by default. Use
`--cacert "$test_dir/tls.pem"` for curl and the synthetic lifetime key
`LPK-01234-56789-ABCDE-FGHJS`. Restart the fake for fresh state and a new
signer, using a fresh output path. The signing private key exists only in
memory. Stop the process and remove the temporary directory after the test.
Use `--no-signer` in place of `--public-key` to test bootstrap HTTP 503.
`--script FILE` takes an object of operation names to queued replies, such as
`{"refresh":[{"status":403,"body":{"code":"suspended","message":"Contact support"}}]}`.
Queued replies override the next calls to that endpoint without changing the
seeded state. In Python tests, use `FakeAccountPortal.queue_response()`.

For a full install, build an archive for the target architecture with
`scripts/build-release.sh`. Copy it and this checkout to a fresh disposable
Debian or Ubuntu VM with systemd. Install curl, jq, OpenSSL and uv first, then
run the commands below from the checkout.

```bash
uv sync --project api --locked
sudo bash tests/e2e/account_portal_install.sh /path/to/lpanel-0.4.0-linux-amd64.tar.gz
```

The VM test starts the fake with a temporary TLS certificate, repacks a copy
of the archive with the fake's public key, and computes a fresh checksum.
It supplies local metadata for the test GitHub repo and runs the full
`install.sh --account-url https://127.0.0.1:8443` flow with TLS verification.
After the install, it verifies the saved token against the public key in the
installed test release and checks that the fingerprint matches this panel.
Discard the VM when finished.

## WordPress administrator login

On a disposable panel VM, provision a client-owned WordPress installation with
working HTTPS, then run `python3 tests/e2e/wordpress_login.py PANEL_URL SITE_ID APP_PATH`.
The script first checks grant write, read-back, and shutdown failures using a disposable WordPress stub.
Enter the test client's session and CSRF cookie values when prompted. The test
calls the client launch API, verifies that a replacement link revokes its
predecessor, and checks that only one of two concurrent redemptions can log in.
