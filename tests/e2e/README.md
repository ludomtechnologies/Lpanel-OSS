# End-to-end tests

Full-system tests live here. Run the T9.4 suite on a fresh disposable Debian 12
VM booted with systemd. Use a VM with the same architecture as the build host
and at least 2 GiB of RAM and 8 GiB of free disk space. The VM needs HTTPS access
to its Debian package repositories. The suite installs nginx, PHP-FPM, MariaDB
and Postfix and writes files under `/etc` and `/opt/lpanel`. After an early
failure you can rerun on the same VM. The runner refreshes its own fixtures and
removes an unfinished release it marked before installation. Once Lpanel
configuration or an installed release exists, restore the clean snapshot or
start with a fresh disposable VM. After a successful run, the VM can be reused
with its distro packages still installed.

## Full install, provisioning, and update suite

Build the test artifacts from the checkout on your development machine or CI
build worker. Use the normal release build prerequisites, including Cargo with
the matching Linux musl target, Node.js/npm, uv, OpenSSL, and minisign.

```bash
bash tests/e2e/make-test-releases.sh
```

The default output is `dist/e2e`, with releases `0.9.0`, `0.9.1` and `0.9.2`
for the build host. The last release contains an API that starts and answers
health requests with a failing status. Pass `--version MAJOR.MINOR.PATCH` to
change the starting version and `--output DIR` to choose a new bundle directory.
The bundle includes a standalone `install.sh` with the test verification key
embedded, a signed `SHA256SUMS` covering the installer and the archives,
`release.pub`, and the fake portal's test-only private key
`portal-signing.pem`. Keep the bundle private and use its keys only in these
VMs. The builder destroys the temporary minisign private key when it exits.

For a run over SSH, provision the VM with root SSH access from
`~/.ssh/lpanel_e2e_vm`, verify its SSH host key, and create the following
marker **inside the VM**.

```bash
install -o root -g root -m 0600 /dev/null /etc/lpanel-e2e-disposable
```

From the development machine or CI worker, run the following command.

```bash
bash tests/e2e/remote.sh HOST
```

The wrapper copies the committed checkout and the bundle to `root@HOST`, runs
the suite, streams the step results, and retrieves logs even if the suite
returns a failure. Local logs are under `dist/e2e-logs.*`. Pass a bundle
directory after `HOST` to override the default. CI can run the same two commands
after provisioning and marking a fresh VM, upload `dist/e2e-logs.*` as artifacts
on success or failure, then destroy the VM. Configure CI to supply the SSH
identity and the verified host key without printing either.

To run directly from a VM console, copy the checkout and bundle to the marked
VM, then run the following as root from the checkout. For arm64, use the
`linux-arm64.tar.gz` filenames.

```bash
media=/root/lpanel-e2e-media
bash tests/e2e/run.sh \
  "$media/lpanel-0.9.0-linux-amd64.tar.gz" \
  "$media/lpanel-0.9.1-linux-amd64.tar.gz" \
  "$media/lpanel-0.9.2-linux-amd64.tar.gz"
```

Copy the entire bundle, including `install.sh`, `SHA256SUMS`, and
`SHA256SUMS.minisig`. The runner verifies the bundle before using its installer.
It checks that every archive contains the same release verification key and
the matching fake portal public key. The updater uses the key saved by the
bundled installer. The runner reads both keys next to release N by default.
Use `--release-key FILE` and `--portal-key FILE` for other paths to the matching
keys. To run a bundle without its detached signature, pass `--allow-unsigned`
to the runner or SSH wrapper. Any detached signature present is still verified.

The suite exercises real Pebble HTTP-01 validation with local DNS. It checks
the four system domains over HTTPS, renders the plan and logs in with
Chromium, consumes a verification email from a local SMTP sink, provisions a
site, and checks the database limit in both the API and MariaDB. It verifies
the expected release and health response after updating and after each kind
of rollback. The final step purges the installation from the release bundle
and checks the filesystem, systemd, local identities, and retained distro
packages. The installer and updater both get a separate unsigned-media
refusal test, even when the main run uses the opt-in flag. The summary reports
PASS, FAIL, and steps skipped because a prerequisite failed. The runner exits
non-zero if any test fails or is skipped. Use `--log-dir` with an unused path
to choose the VM log destination.

The argument, VM guard, and retry cleanup test runs safely with fixtures on a development
machine.

```bash
bash tests/installer/e2e_guard_test.sh
```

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
