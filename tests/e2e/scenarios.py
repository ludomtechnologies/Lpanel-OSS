"""HTTP, browser and SMTP fixtures for run.sh on the disposable VM."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from email import policy
from email.message import Message
from email.parser import BytesParser
from http.cookiejar import DefaultCookiePolicy, MozillaCookieJar
from http.cookies import SimpleCookie
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import (
    HTTPCookieProcessor,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

if TYPE_CHECKING:
    from aiosmtpd.smtp import SMTP, Envelope, Session
    from playwright.sync_api import Browser, Page

WORK = Path(os.environ["LPANEL_E2E_WORK"])
ADMIN = os.environ["LPANEL_E2E_ADMIN"]
PANEL = os.environ["LPANEL_E2E_PANEL"]
MAIL = os.environ["LPANEL_E2E_MAIL"]
LANDING = os.environ["LPANEL_E2E_LANDING"]
SITE = os.environ["LPANEL_E2E_SITE"]
CLIENT = f"customer@{SITE}"
SESSION = "__Host-lpanel-session"
PLAN_SLUG = "e2e-plan"
PLAN_NAME = "Disposable VM Hosting"
BROWSER_TIMEOUT = 25_000


def require(condition: object, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> None:
        return None


class Web:
    def __init__(self, name: str) -> None:
        self.path = WORK / f"{name}.cookies"
        self.cookies = MozillaCookieJar(
            self.path,
            policy=DefaultCookiePolicy(
                strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain
            ),
        )
        if self.path.exists():
            self.cookies.load(ignore_discard=True)
        self.opener = build_opener(
            ProxyHandler({}),
            NoRedirects(),
            HTTPSHandler(
                context=ssl.create_default_context(cafile=WORK / "pebble-root.pem")
            ),
            HTTPCookieProcessor(self.cookies),
        )

    def request(
        self,
        host: str,
        path: str,
        expected: int = 200,
        *,
        method: str = "GET",
        data: dict[str, object] | None = None,
        csrf: str | None = None,
        scheme: str = "https",
    ) -> tuple[Message, bytes]:
        headers = {}
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        if csrf is not None:
            headers["X-CSRF-Token"] = csrf
        req = Request(
            f"{scheme}://{host}{path}", data=body, headers=headers, method=method
        )
        try:
            response = self.opener.open(req, timeout=15)
        except HTTPError as error:
            response = error
        with response:
            require(
                response.status == expected,
                f"{method} {host}{path}: expected HTTP {expected}, got {response.status}",
            )
            self.cookies.save(ignore_discard=True)
            return response.headers, response.read()

    def json(self, host: str, path: str, expected: int = 200, **kwargs: Any) -> Any:
        return json.loads(self.request(host, path, expected, **kwargs)[1])

    def csrf(self, host: str) -> str:
        return self.json(host, "/api/auth/csrf")["csrf_token"]

    def post(
        self,
        host: str,
        path: str,
        data: dict[str, object],
        expected: int,
        *,
        csrf: str | None = None,
    ) -> tuple[Message, bytes]:
        return self.request(
            host,
            path,
            expected,
            method="POST",
            data=data,
            csrf=csrf if csrf is not None else self.csrf(host),
        )

    def cookie_header(self, host: str, path: str) -> str:
        req = Request(f"https://{host}{path}")
        self.cookies.add_cookie_header(req)
        return req.get_header("Cookie", "")


@contextmanager
def headless_chromium(*args: str) -> Iterator[tuple[Browser, str]]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        chromium = playwright.chromium
        instance = chromium.launch(
            channel="chromium",
            headless=True,
            timeout=BROWSER_TIMEOUT,
            args=["--no-proxy-server", *args],
        )
        try:
            yield instance, chromium.executable_path
        finally:
            instance.close()


def browser_check() -> None:
    with headless_chromium() as (instance, path):
        page = instance.new_page()
        page.goto("data:text/html,<title>Lpanel E2E</title>", timeout=BROWSER_TIMEOUT)
        require(page.title() == "Lpanel E2E", "Chromium did not render the test page")
        print(f"Chromium {instance.version} at {path}")


@contextmanager
def browser(host: str) -> Iterator[Page]:
    cert = Path("/etc/letsencrypt/live") / host / "cert.pem"
    pem = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
    der = subprocess.check_output(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], input=pem
    )
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    # Chromium runs inside the disposable VM. Pin the test leaf's key.
    with headless_chromium(f"--ignore-certificate-errors-spki-list={pin}") as (
        instance,
        _,
    ):
        page = instance.new_page()
        page.set_default_timeout(BROWSER_TIMEOUT)
        page.goto(f"https://{host}/")
        yield page


def browser_login(host: str, identifier: str, password: str) -> None:
    from playwright.sync_api import Error, expect

    home = f"https://{host}/"
    with browser(host) as page:
        identifier_field = page.locator("#login-identifier")
        identifier_field.fill(identifier)
        try:
            page.locator("#login-password").fill(password)
        except Error:
            raise RuntimeError("Could not fill the login password field") from None
        page.locator("form button[type=submit]").click()
        page.wait_for_url(home)
        expect(identifier_field).to_have_count(0, timeout=BROWSER_TIMEOUT)
        require(
            any(cookie["name"] == SESSION for cookie in page.context.cookies(home)),
            "Login did not set a session cookie",
        )


def domains() -> None:
    web = Web("domains")
    for host in (ADMIN, PANEL, LANDING):
        _, body = web.request(host, "/")
        require(b'<div id="app">' in body, f"{host} did not serve its SPA")
    headers, _ = web.request(MAIL, "/", 301)
    require(headers["Location"] == f"https://{PANEL}/", "wrong mail host redirect")


def login(role: str, host: str, other: str, identifier: str, password: str) -> None:
    browser_login(host, identifier, password)
    web = Web(role)
    credentials = {"identifier": identifier, "password": password}
    headers, data = web.post(host, "/api/auth/login", credentials, 200)
    user = json.loads(data)["user"]
    require(user["role"] == role, f"expected a {role} session")
    if role == "client":
        require(user["email_verified_at"], "client email was not verified")
    cookies = SimpleCookie()
    for header in headers.get_all("Set-Cookie", []):
        cookies.load(header)
    for name in (SESSION, "__Host-lpanel-csrf"):
        cookie = cookies.get(name)
        require(cookie is not None, f"{role} login did not issue {name}")
        require(
            not cookie["domain"]
            and cookie["path"] == "/"
            and cookie["secure"]
            and cookie["httponly"]
            and cookie["samesite"].lower() == "lax",
            f"{role} cookie {name} has unsafe attributes",
        )

    wrong = Web(f"{role}-wrong")
    headers, data = wrong.post(other, "/api/auth/login", credentials, 401)
    require(
        json.loads(data)["detail"] == "Invalid credentials.", "wrong-domain login error"
    )
    require(not headers.get_all("Set-Cookie"), "wrong-domain login issued a cookie")


def admin_login() -> None:
    lines = Path("/root/lpanel-credentials.txt").read_text().splitlines()
    (password,) = (
        line.split(":", 1)[1].strip()
        for line in lines
        if line.lstrip().startswith("Password:")
    )
    login("admin", ADMIN, PANEL, "admin", password)


def client_login() -> None:
    login("client", PANEL, ADMIN, CLIENT, (WORK / "client-password").read_text())


class UnixAPI(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/lpanel-api/proxy.sock")


def direct_admin_request(host: str, cookie: str) -> tuple[int, dict[str, Any]]:
    connection = UnixAPI(host, timeout=5)
    try:
        connection.request(
            "GET",
            "/api/admin/me",
            headers={
                "Host": host,
                "Cookie": cookie,
                "X-Real-IP": "127.0.0.1",
            },
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def isolation() -> None:
    admin_web, client_web = Web("admin"), Web("client")
    for web, host, role, other in (
        (admin_web, ADMIN, "admin", PANEL),
        (client_web, PANEL, "client", ADMIN),
    ):
        path = f"/api/{role}/me"
        require(web.json(host, path)["role"] == role, f"{role} session is not usable")
        require(
            SESSION in web.cookie_header(host, path), f"missing {role} session cookie"
        )
        for domain in (other, LANDING, MAIL, f"child.{host}"):
            require(
                SESSION not in web.cookie_header(domain, path),
                f"{role} session cookie would be sent to {domain}",
            )
        web.request(other, f"/api/{'client' if role == 'admin' else 'admin'}/me", 401)
    client_web.request(PANEL, "/api/admin/me", 404)

    cookie = admin_web.cookie_header(ADMIN, "/api/admin/me")
    status, data = direct_admin_request(ADMIN, cookie)
    require(
        status == 200 and data["role"] == "admin", "direct API session control failed"
    )
    status, data = direct_admin_request(PANEL, cookie)
    require(
        status == 403 and data["detail"] == "Administrator host required.",
        "the API did not enforce the admin Host on its Unix socket",
    )


def plan() -> None:
    from playwright.sync_api import expect

    web = Web("admin")
    plan_data = {
        "slug": PLAN_SLUG,
        "name": PLAN_NAME,
        "is_public": True,
        "price_cents": 500,
        "currency": "USD",
        "period": "monthly",
        "disk_mb": 1024,
        "bandwidth_gb": 10,
        "max_sites": 1,
        "max_databases": 1,
    }
    _, data = web.post(ADMIN, "/api/admin/plans", plan_data, 201)
    created = json.loads(data)
    require(created["slug"] == PLAN_SLUG and created["is_public"], "plan is not public")
    settings = web.json(ADMIN, "/api/admin/settings")
    result = web.json(
        ADMIN,
        "/api/admin/settings",
        method="PUT",
        csrf=web.csrf(ADMIN),
        data={"revision": settings["revision"], "signups_open": True},
    )
    require(result["signups_open"], "admin could not open signups")
    public = Web("landing").json(LANDING, "/api/public/plans")
    require(
        any(row["slug"] == PLAN_SLUG for row in public),
        "plan is missing from public API",
    )
    with browser(LANDING) as page:
        heading = page.locator("main article").get_by_role(
            "heading", level=2, name=PLAN_NAME, exact=True
        )
        expect(heading).to_be_visible(timeout=BROWSER_TIMEOUT)


def smtp() -> None:
    from aiosmtpd.controller import Controller

    class Capture:
        async def handle_DATA(
            self, server: SMTP, session: Session, envelope: Envelope
        ) -> str:
            message = WORK / f"{secrets.token_hex(12)}.tmp"
            message.write_bytes(envelope.original_content)
            message.rename(message.with_suffix(".eml"))
            return "250 Accepted"

    controller = Controller(Capture(), hostname="127.0.0.1", port=12525)
    controller.start()
    try:
        with (WORK / "smtp-ready").open("x"):
            pass
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        while True:
            signal.pause()
    finally:
        controller.stop()


def verification_token() -> str:
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        for path in WORK.glob("*.eml"):
            message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
            if CLIENT not in [address.addr_spec for address in message["To"].addresses]:
                continue
            text = message.get_body(preferencelist=("plain",)).get_content()
            for candidate in re.findall(r"https://[^\s<>]+", text):
                url = urlsplit(candidate)
                if url.netloc == PANEL and url.path == "/verify-email":
                    tokens = parse_qs(url.fragment).get("signup", [])
                    if len(tokens) == 1:
                        return tokens[0]
        time.sleep(1)
    raise RuntimeError(
        "No signup verification link for the client arrived in the SMTP sink"
    )


def signup() -> None:
    landing = Web("landing")
    site = landing.json(LANDING, "/api/public/site")
    require(
        site["signups_open"] and site["panel_url"] == f"https://{PANEL}/",
        "landing signups are not open on the expected panel",
    )
    plan_data = landing.json(LANDING, f"/api/public/plans/{PLAN_SLUG}")
    landing.post(
        LANDING,
        "/api/public/signup",
        {
            "name": "E2E Client",
            "email": CLIENT,
            "plan_slug": PLAN_SLUG,
            "plan_revision": plan_data["signup_revision"],
            "primary_domain": SITE,
        },
        202,
        csrf=site["csrf_token"],
    )
    token = verification_token()
    web = Web("verify")
    _, review = web.post(PANEL, "/api/auth/signup-details", {"token": token}, 200)
    require(
        json.loads(review)["primary_domain"] == SITE,
        "signup review has the wrong domain",
    )
    password = f"Aa1!{secrets.token_hex(18)}"
    web.post(
        PANEL,
        "/api/auth/verify-email",
        {"token": token, "signup": True, "password": password},
        204,
    )
    (WORK / "client-password").write_text(password)


def approval() -> None:
    web = Web("admin")
    (order,) = (
        row
        for row in web.json(ADMIN, "/api/admin/orders")
        if row["primary_domain"] == SITE
    )
    require(
        order["status"] == "pending" and order["confirmed_at"],
        "signup did not generate a confirmed pending order",
    )
    _, data = web.post(
        ADMIN,
        f"/api/admin/orders/{order['id']}/approve",
        {"revision": order["revision"]},
        202,
    )
    job_id = json.loads(data)["job_id"]
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        job = web.json(ADMIN, f"/api/admin/jobs/{job_id}")
        require(job["status"] != "failed", f"provisioning failed: {job['error']}")
        if job["status"] == "ok":
            break
        time.sleep(1)
    else:
        raise RuntimeError("Provisioning job did not finish")
    (provisioned,) = (
        row for row in web.json(ADMIN, "/api/admin/orders") if row["id"] == order["id"]
    )
    require(provisioned["status"] == "provisioned", "order did not become provisioned")
    _, body = web.request(SITE, "/", scheme="http")
    require(
        b"<h1>Your website is ready</h1>" in body, "hosted placeholder was not served"
    )


def database() -> None:
    web = Web("client")
    (account,) = web.json(PANEL, "/api/client/accounts")
    require(
        account["plan"]["max_databases"] == 1,
        "the provisioned account has the wrong limit",
    )
    name = f"{account['username']}_testdb"
    excess = f"{account['username']}_excess"
    _, data = web.post(
        PANEL,
        "/api/client/databases",
        {
            "account_id": account["id"],
            "name": name,
            "db_user": name,
        },
        201,
    )
    require(json.loads(data)["password"], "MariaDB credentials were not issued")
    _, data = web.post(
        PANEL,
        "/api/client/databases",
        {
            "account_id": account["id"],
            "name": excess,
            "db_user": excess,
        },
        409,
    )
    require(
        "database limit" in json.loads(data)["detail"],
        "second database rejected for wrong reason",
    )
    rows = web.json(PANEL, "/api/client/databases")
    require(
        [row["name"] for row in rows] == [name], "unexpected databases in the panel"
    )
    schemas = subprocess.check_output(
        ["mariadb", "--batch", "--skip-column-names"],
        input="SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA;\n",
        text=True,
    ).splitlines()
    require(name in schemas and excess not in schemas, "unexpected schemas in MariaDB")


def phpmyadmin() -> None:
    web = Web("admin")
    for path in ("/phpmyadmin", "/phpmyadmin/", "/phpmyadmin/index.php"):
        web.request(ADMIN, path, 404)


def jailed_ssh() -> None:
    admin, client = Web("admin"), Web("client")
    (plan,) = [plan for plan in admin.json(ADMIN, "/api/admin/plans") if plan["slug"] == PLAN_SLUG]
    plan_path = f"/api/admin/plans/{plan['id']}"
    (account,) = client.json(PANEL, "/api/client/ssh")["accounts"]
    keys = f"/api/client/ssh/{account['id']}/keys"
    identity = WORK / "jailed-ssh-key"
    host_keys = WORK / "jailed-ssh-known-hosts"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity], check=True)
    host_keys.write_text(
        "[127.0.0.1]:2222 " + Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text()
    )
    ssh = [
        "ssh", "-F", "/dev/null", "-p", "2222", "-i", str(identity),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={host_keys}",
        "-l", account["username"], "127.0.0.1",
    ]

    def allow(enabled: bool) -> None:
        current = admin.json(ADMIN, plan_path)
        admin.json(
            ADMIN, plan_path, method="PATCH", csrf=admin.csrf(ADMIN),
            data={"revision": current["revision"], "ssh_enabled": enabled},
        )

    def denied() -> None:
        result = subprocess.run([*ssh, "true"], capture_output=True, text=True, timeout=25)
        require(
            result.returncode == 255 and "Permission denied (publickey)" in result.stderr,
            f"jailed SSH did not reject authentication: {result.stderr}",
        )

    try:
        _, activation = admin.post(ADMIN, "/api/admin/tools/ssh/enable", {}, 202)
        job_id = json.loads(activation)["job_id"]
        deadline = time.monotonic() + 225
        while True:
            result = admin.json(ADMIN, f"/api/admin/jobs/{job_id}")
            if result["status"] == "ok":
                break
            require(result["status"] != "failed", f"SSH activation failed: {result['error']}")
            require(time.monotonic() < deadline, "SSH activation timed out")
            time.sleep(0.5)
        allow(True)
        denied()
        _, response = client.post(PANEL, keys, {
            "label": "VM test", "public_key": identity.with_suffix(".pub").read_text(),
        }, 201)
        key = json.loads(response)
        result = subprocess.run(
            [*ssh[:-1], "-tt", ssh[-1], 'test "$(id -u)" -ne 0 && test "$PWD" = "$HOME" '
             '&& test "$(ls /home)" = "$USER" && test ! -e /etc/shadow '
             '&& test ! -e /proc/1 && test ! -e /run/lpanel/agent.sock '
             '&& touch .lpanel-ssh-e2e && rm .lpanel-ssh-e2e && printf jailed'],
            capture_output=True, text=True, timeout=25,
        )
        require(result.returncode == 0 and "jailed" in result.stdout,
                f"SSH jail could not complete the isolation probe: {result.stderr}")

        account_path = f"/api/admin/accounts/{account['id']}"
        with subprocess.Popen(
            [*ssh, "printf 'ready\\n'; cat"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as session:
            try:
                require(
                    session.stdout is not None
                    and select.select([session.stdout], [], [], 15)[0]
                    and session.stdout.readline() == b"ready\n",
                    "Could not open an SSH session before suspension",
                )
                slice_path = Path("/sys/fs/cgroup/lpanel.slice/lpanel-ssh.slice")
                require(
                    (slice_path / "memory.max").read_text().strip() == str(192 * 1024 * 1024),
                    "SSH connections do not share the configured memory cap",
                )
                require(
                    (slice_path / "memory.swap.max").read_text().strip() == "0",
                    "SSH slice allows swap",
                )
                quota, period = (slice_path / "cpu.max").read_text().split()
                require(
                    quota.isdecimal() and 0 < int(quota) <= int(period) // 2,
                    "SSH connections do not share the configured CPU cap",
                )
                admin.post(ADMIN, f"{account_path}/suspend", {}, 200)
                try:
                    require(session.wait(timeout=10) != 0, "SSH session exited without a disconnect")
                    denied()
                finally:
                    admin.post(ADMIN, f"{account_path}/unsuspend", {}, 200)
            finally:
                if session.poll() is None:
                    session.kill()

        deadline = time.monotonic() + 10
        while subprocess.check_output(
            ["systemctl", "list-units", "--all", "--plain", "--no-legend", "lpanel-ssh@*.service"],
        ).strip():
            require(time.monotonic() < deadline, "Closed SSH connection units were retained")
            time.sleep(0.2)
        allow(False)
        denied()
        allow(True)
        client.request(PANEL, f"{keys}/{key['id']}", 204, method="DELETE", csrf=client.csrf(PANEL))
        denied()
    finally:
        subprocess.run(["systemctl", "disable", "--now", "lpanel-ssh.socket"], check=True)
        allow(False)
        identity.unlink(missing_ok=True)
        identity.with_suffix(".pub").unlink(missing_ok=True)


if __name__ == "__main__":
    steps = {
        "browser-check": browser_check,
        "domains": domains,
        "smtp": smtp,
        "admin-login": admin_login,
        "plan": plan,
        "signup": signup,
        "client-login": client_login,
        "isolation": isolation,
        "approval": approval,
        "database": database,
        "jailed-ssh": jailed_ssh,
        "phpmyadmin": phpmyadmin,
    }
    steps[sys.argv[1]]()
