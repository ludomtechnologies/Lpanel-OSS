"""Audit the built panels and capture screenshots with synthetic data.

Run after npm run build. From the repository root, create the response schemas with
cd api && uv run python -c 'import json; from lpanel.main import create_app; print(json.dumps(create_app().openapi()))' >/tmp/lpanel-openapi.json
Then run from the repository root with Chromium installed for Playwright:
uv run --no-project --with playwright==1.65.3 python web/tests/responsive-browser.py /tmp/lpanel-openapi.json /tmp/lpanel-responsive
"""

import json
import mimetypes
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page, expect, sync_playwright

WEB = Path(__file__).resolve().parents[1]
DOMAIN = "studio.example.test"
DATE = "2026-12-15T10:30:00Z"
PLAN = {
    "id": 2,
    "name": "Studio",
    "slug": "studio",
    "disk_mb": 10240,
    "bandwidth_gb": 100,
    "max_sites": 10,
    "max_databases": 5,
    "mail_quota_mb": 512,
    "max_domain_attachments": 10,
    "price_cents": 1200,
    "currency": "USD",
    "period": "monthly",
    "is_public": True,
}
ACCOUNT = {
    "id": 7,
    "username": "studio",
    "status": "active",
    "plan_id": 2,
    "owner_user_id": 8,
    "plan": PLAN,
    "site_count": 2,
    "database_count": 4,
    "disk_used_mb": 1204,
    "bandwidth_used_gb": 8,
}
SITE = {
    "id": 1,
    "account_id": 7,
    "domain": DOMAIN,
    "php_version": "8.4",
    "ssl_enabled": True,
    "ssl_pending": False,
    "aliases": [f"www.{DOMAIN}"],
    "pointers": [],
    "pending_action": None,
    "certificate": {"expires_at": "2027-03-15T10:30:00Z"},
}
SITES = [
    SITE,
    dict(SITE, id=2, domain="journal.example.test", aliases=[], ssl_enabled=False),
]
USER = {
    "id": 8,
    "name": "Avery Stone",
    "email": "avery@example.test",
    "role": "client",
    "status": "active",
    "email_verified_at": DATE,
}
MAIL_DOMAIN = {
    "site_id": 1,
    "account_id": 7,
    "domain": DOMAIN,
    "revision": 1,
    "authorized": True,
    "state": "applied",
    "mailboxes": [{"local": "hello", "quota_mb": 256, "vacation": None, "filters": []}],
    "forwarders": [],
    "lists": [],
    "catch_all": None,
}
MAIL = {
    "enabled": True,
    "host": "mail.example.test",
    "domains": [MAIL_DOMAIN],
    "submission": {"starttls_port": 587, "implicit_tls_port": 465},
}
ARCHIVE = {
    "id": "a" * 32,
    "status": "ok",
    "job_id": "35",
    "created_at": DATE,
    "size_bytes": 52428800,
    "databases": [],
    "remote_status": "uploaded",
}
ZONE = {
    "domain": DOMAIN,
    "status": "published",
    "nameservers": ["ns1.example.test", "ns2.example.test"],
    "revision": 1,
    "record_limit": 100,
    "dnssec": {"available": True, "enabled": False},
    "records": [
        {"name": "@", "type": "A", "ttl": 300, "value": "192.0.2.42"},
        {"name": "www", "type": "CNAME", "ttl": 300, "value": f"{DOMAIN}."},
    ],
    "replicas": [],
}
TRAFFIC = {"hits": 125, "pages": 90, "visits": 32, "bytes": 320000}
JOB = {
    "id": "35",
    "status": "ok",
    "kind": "backup.create",
    "result": {},
    "created_at": DATE,
    "finished_at": DATE,
}
LICENSE = {"state": "active", "message": "Active", "plan": "yearly"}
BACKUPS = [
    {
        "id": "7",
        "available": True,
        "active": True,
        "username": "studio",
        "backups": [ARCHIVE],
    }
]

FIXTURES = {
    "/api/public/site": {"brand_name": "Northstar Hosting"},
    "/api/auth/csrf": {"csrf_token": "browser-fixture"},
    "/api/auth/api-keys": {
        "areas": [{"area": "sites", "permissions": ["read", "full"]}],
        "keys": [
            {
                "id": "1",
                "name": "Studio automation",
                "scopes": {"sites": "read"},
                "allowed_ips": ["192.0.2.0/24"],
                "created_at": DATE,
                "expires_at": "2030-01-01T00:00:00Z",
                "last_used_at": DATE,
            },
        ],
    },
    "/api/auth/two-factor": {"enabled": False, "required": False},
    "/api/admin/license": LICENSE,
    "/api/admin/settings": {
        "brand_name": "Northstar Hosting",
        "brand_color": "#c63131",
        "logo_url": None,
        "smtp_sender": "hosting@example.test",
        "signups_open": True,
        "revision": 1,
        "hero_headline": "Hosting for independent studios",
        "features": [],
        "faq": [],
    },
    "/api/admin/updates": {"status": {"state": "up_to_date", "auto_update": True}},
    "/api/admin/system/info": {
        "version": "dev",
        "load": [0.22, 0.31, 0.25],
        "php_versions": ["8.4"],
        "disk": {"available_bytes": 25000000000, "total_bytes": 50000000000},
        "health": {"recovery_errors": []},
    },
    "/api/admin/system/services": {
        "services": [{"service": "nginx", "status": "active", "critical": True}]
    },
    "/api/admin/plans": [PLAN],
    "/api/admin/clients": {"items": [USER]},
    "/api/admin/accounts": [ACCOUNT],
    "/api/admin/sites": SITES,
    "/api/admin/mail": MAIL,
    "/api/admin/firewall": {
        "policy": {
            "enabled": False,
            "allow_ips": [],
            "block_ips": [],
            "ssh_sources": [],
            "extra_ports": [],
            "ssh_port": 22,
        },
        "pending": None,
        "bans": [],
    },
    "/api/client/accounts": [ACCOUNT],
    "/api/client/profile": {"user": USER, "csrf_token": "browser-fixture"},
    "/api/client/accounts/7/resource-usage": {
        "supported": True,
        "groups": [
            {
                "label": "Hosting account",
                "cpu_usec": 4380000,
                "memory_bytes": 122880000,
                "read_bytes": 1048576,
                "write_bytes": 4194304,
                "tasks": 11,
            },
        ],
    },
    "/api/client/databases": [
        {
            "id": 12 + index,
            "account_id": 7,
            "account_username": "studio",
            "name": f"studio_{name}",
            "db_user": f"studio_{name}user",
            "engine": "mariadb",
            "created_at": DATE,
            "phpmyadmin_available": False,
        }
        for index, name in enumerate(("main", "journal", "store", "archive"))
    ],
    "/api/client/sites": SITES,
    "/api/client/sites/php-versions": {
        "versions": ["8.4", "8.3"],
        "default_version": "8.4",
    },
    "/api/client/sites/1/domain-connection": {
        "address": "192.0.2.42",
        "status": "connected",
    },
    "/api/client/sites/1/apps": [{"app": "wordpress", "version": "6.9", "path": "/"}],
    "/api/client/sites/1/runtime": {
        "node_enabled": True,
        "python_enabled": False,
        "redis_enabled": True,
        "redis": None,
        "apps": [],
    },
    "/api/client/sites/1/page-cache": {"enabled": False},
    "/api/client/sites/1/wordpress": [],
    "/api/client/traffic/sites": {"items": [{"id": "1", "domain": DOMAIN}]},
    "/api/client/traffic/sites/1": {
        "totals": TRAFFIC,
        "collected_at": 1797330600,
        "processed_through": 1797330600,
        "days": {"1": TRAFFIC},
        "unique_visitors": 28,
        "top_pages": [{"label": "/about", "count": 25}],
        "referrers": [],
        "user_agents": [],
        "countries": [],
        "statuses": {"200": 125},
    },
    "/api/client/sites/uptime": {
        "sites": [
            {
                "key": "site:1",
                "status": "up",
                "uptime_percent": 99.98,
                "label": DOMAIN,
                "observed_seconds": 600000,
                "downtime_seconds": 120,
            }
        ],
        "services": [],
    },
    "/api/client/files/accounts": [{"id": "7", "username": "studio", "active": True}],
    "/api/client/files/7/entries": {
        "entries": [
            {
                "name": "public_html",
                "kind": "directory",
                "size": 0,
                "mode": 493,
                "can_chmod": True,
            },
            {
                "name": "README-" + "long-filename-" * 6 + ".txt",
                "kind": "file",
                "size": 1200,
                "mode": 420,
                "can_chmod": True,
                "can_edit": True,
            },
        ]
    },
    "/api/client/dns/zones": [ZONE],
    f"/api/client/dns/zones/{DOMAIN}": ZONE,
    "/api/client/apps": [
        {
            "app": "wordpress",
            "default_version": "6.9",
            "enabled": True,
            "wordpress_sets": [],
        }
    ],
    "/api/client/mail": MAIL,
    "/api/client/mail/1": MAIL_DOMAIN,
    "/api/client/backups": BACKUPS,
    "/api/client/upgrade-options": {
        "accounts": [
            {
                "account_id": "7",
                "username": "studio",
                "current_plan_name": "Studio",
                "provisioned_disk_mb": 10240,
                "plans": [
                    dict(
                        PLAN, id=3, name="Studio Plus", disk_mb=20480, price_cents=2400
                    )
                ],
            },
        ],
        "replacement": None,
    },
    "/api/client/ssh": {
        "host": "ssh.example.test",
        "port": 22,
        "accounts": [
            {
                "id": "7",
                "username": "studio",
                "enabled": True,
                "available": True,
                "keys": [
                    {
                        "id": "1",
                        "label": "Studio laptop",
                        "fingerprint": "SHA256:" + "x" * 43,
                    }
                ],
            },
        ],
    },
    "/api/client/disk-usage/accounts": [{"id": "7", "username": "studio"}],
    "/api/client/disk-usage/accounts/7": {
        "total": {"bytes": 1204000000, "inodes": 200},
        "complete": True,
        "measured_at": DATE,
        "directories": [
            {"parent": "", "name": "web", "usage": {"bytes": 104857600, "inodes": 150}},
            {"parent": "", "name": "mail", "usage": {"bytes": 41943040, "inodes": 50}},
        ],
    },
    "/api/client/login-logs": {
        "items": [
            {
                "id": "1",
                "occurred_at": DATE,
                "source": "panel",
                "principal": USER["email"],
                "ip": "192.0.2.42",
                "success": True,
                "two_factor_used": True,
                "attempt_count": 1,
            },
        ]
    },
    "/api/client/notifications": {
        "email": True,
        "email_default": True,
        "email_address": USER["email"],
        "telegram_configured": False,
        "webhook_configured": False,
        "events": [
            {
                "kind": "ssl_expiring",
                "label": "Certificate expiring",
                "default": True,
                "override": None,
            },
            {
                "kind": "backup_failed",
                "label": "Backup failed",
                "default": True,
                "override": None,
            },
        ],
    },
    "/api/client/billing": {
        "test_mode": True,
        "can_manage_payment_methods": True,
        "invoices": {
            "items": [
                {
                    "id": "1",
                    "number": "LP-2026-0001",
                    "description": "Studio hosting",
                    "currency": "USD",
                    "total_cents": "1200",
                    "due_on": "2026-12-25",
                    "status": "unpaid",
                    "pdf_available": True,
                    "payable": True,
                },
            ]
        },
    },
    "/api/client/jobs/35": JOB,
    "/api/admin/jobs/35": JOB,
    "/api/reseller/privileges": {
        "can_manage_clients": True,
        "can_manage_plans": True,
        "max_clients": 10,
    },
    "/api/reseller/clients": [USER],
    "/api/reseller/plans": [PLAN],
}


def paths(source):
    return re.findall(r"\bpath: '(/[^']*)'", (WEB / "src" / source).read_text())


def pages():
    clients = [path for path in paths("panel/routes.ts") if ":" not in path]
    clients += [
        "/sites/1",
        "/login",
        "/two-factor/verify",
        "/two-factor/enroll",
        "/jobs/35",
    ]
    tabs_source = (WEB / "src/panel/site-tabs.ts").read_text()
    clients += [
        f"/sites/1/{tab}"
        for tab in re.findall(r"\bid: '([^']+)'", tabs_source)
        if tab != "overview"
    ]
    admins = [
        path
        for path in paths("admin/routes.ts")
        if path not in ("/tools", "/settings") and ":" not in path
    ]
    admins += [
        "/login",
        "/two-factor/verify",
        "/two-factor/enroll",
        "/jobs/35",
        "/sites/1/error-logs",
    ]
    admins += [
        f"/settings/{section}"
        for section in re.findall(
            r"\bid: '([^']+)'",
            (WEB / "src/admin/settings-sections.ts").read_text(),
        )
    ]
    return clients, admins


class FixtureServer:
    def __init__(self, schema):
        self.definitions = schema["components"]["schemas"]
        self.endpoints = [
            (
                re.compile(re.sub(r"\{[^}]+}", "[^/]+", path)),
                operation["get"]["responses"],
            )
            for path, operation in schema["paths"].items()
            if "get" in operation
        ]
        self.role = "client"
        self.path = "/"
        self.missing = set()

    def sample(self, model):
        if "$ref" in model:
            return self.sample(self.definitions[model["$ref"].rsplit("/", 1)[-1]])
        if "default" in model:
            return model["default"]
        choices = model.get("anyOf") or model.get("oneOf")
        if choices:
            return self.sample(
                next((c for c in choices if c.get("type") == "null"), choices[0])
            )
        if "enum" in model:
            return model["enum"][0]
        if "const" in model:
            return model["const"]
        kind = model.get("type")
        if kind == "object" or "properties" in model:
            return {
                key: self.sample(value)
                for key, value in model.get("properties", {}).items()
            }
        if kind == "string" and model.get("format") in ("date-time", "date"):
            return DATE[:10] if model["format"] == "date" else DATE
        return {
            "array": [],
            "boolean": False,
            "integer": 0,
            "number": 0,
            "string": "",
        }.get(kind)

    def handle(self, route):
        request = route.request
        url = urlsplit(request.url)
        if url.hostname not in (
            "panel.review.example.test",
            "admin.review.example.test",
        ):
            return route.abort()
        if url.path.startswith("/api/"):
            return self.api(route, url)
        root = WEB / "dist" / url.hostname.split(".")[0]
        path = root / (
            "index.html"
            if request.resource_type == "document"
            else url.path.lstrip("/")
        )
        if not path.is_file():
            return route.fulfill(status=404)
        styles = " 'unsafe-inline'" if self.path == "/terminal" else ""
        csp = (
            f"default-src 'none'; script-src 'self'; style-src 'self'{styles}; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'"
        )
        return route.fulfill(
            body=path.read_bytes(),
            content_type=mimetypes.guess_type(path)[0],
            headers={"Content-Security-Policy": csp},
        )

    def api(self, route, url):
        path = url.path
        if path in ("/api/admin/me", "/api/auth/me", "/api/client/me"):
            if self.path.startswith("/two-factor/"):
                step = "enroll" if self.path.endswith("/enroll") else "verify"
                return route.fulfill(
                    status=401,
                    json={"detail": "Verification required"},
                    headers={"X-Panel-Two-Factor-Step": step},
                )
            return route.fulfill(json=dict(USER, role=self.role))
        if route.request.method == "POST" and path in (
            "/api/auth/verify-email",
            "/api/auth/reset-password",
        ):
            return route.fulfill(status=204)
        if route.request.method != "GET":
            self.missing.add(f"{route.request.method} {path}")
            return route.fulfill(status=405)
        if path in FIXTURES:
            data = FIXTURES[path]
            if path == "/api/client/traffic/sites/1":
                data = dict(
                    data, month=parse_qs(url.query).get("month", ["2026-12"])[0]
                )
            return route.fulfill(json=data)
        for pattern, responses in self.endpoints:
            if pattern.fullmatch(path):
                model = (
                    responses.get("200", {})
                    .get("content", {})
                    .get("application/json", {})
                    .get("schema")
                )
                if model:
                    return route.fulfill(json=self.sample(model))
        self.missing.add(path)
        return route.fulfill(status=404, json={"detail": "No fixture for this read"})


def measure(page, width):
    return page.evaluate(
        """width => ({
      scroll: document.documentElement.scrollWidth,
      breadcrumbOverlap: [...document.querySelectorAll('.breadcrumbs > *')].filter(el => {
        const box = el.getBoundingClientRect()
        const next = el.nextElementSibling?.getBoundingClientRect()
        return box.width && next?.width && box.right > next.left + 1
      }).map(el => el.textContent.trim()),
      overflow: [...document.querySelectorAll('main *')].filter(el => {
        const box = el.getBoundingClientRect()
        return box.width && (box.right > width + 1 || box.left < -1)
          && !el.closest('.sr-only, .data-table, [hidden], svg, dialog:not([open])')
      }).slice(0, 8).map(el => [el.tagName, el.className, el.textContent.trim().slice(0, 65)]),
      small: [...document.querySelectorAll('main :is(button, select, textarea, input:not([type=hidden],[type=radio],[type=checkbox]), summary, .button-link)')]
        .filter(el => { const r = el.getBoundingClientRect(); return r.width && r.height && (r.width < 43.9 || r.height < 43.9) })
        .slice(0, 10).map(el => [el.tagName, el.className, el.innerText.trim().slice(0, 65)]),
    })""",
        width,
    )


def visit(page, server, panel, path):
    server.role = (
        "admin"
        if panel == "admin"
        else "reseller"
        if path.startswith("/reseller/")
        else "client"
    )
    server.path = path
    server.missing.clear()
    fragment = (
        "#token=" + "a" * 64 if panel == "panel" and path == "/reset-password" else ""
    )
    page.goto(
        f"https://{panel}.review.example.test{path}{fragment}",
        wait_until="networkidle",
        timeout=10000,
    )
    expect(page.locator("#main-content")).to_be_visible(timeout=5000)
    assert urlsplit(page.url).path == path, (path, page.url)
    page.evaluate("document.fonts.ready")
    assert not server.missing, (path, sorted(server.missing))


def check_components(page, width, output):
    table = page.get_by_role("table", name="Sites", exact=True)
    expect(table.get_by_role("columnheader", name="Secure browsing")).to_be_attached()
    expect(table.get_by_role("rowheader").first).to_contain_text(DOMAIN)
    expect(table.locator("tbody tr").first).to_have_css(
        "display", "block" if width <= 800 else "table-row"
    )
    expect(table.locator('[data-label="Secure browsing"]').first).to_have_css(
        "display", "grid" if width <= 800 else "table-cell"
    )
    expect(table.locator("td").first).to_contain_text("studio")
    page.get_by_role("searchbox", name="Search sites").fill("journal")
    expect(table.get_by_role("rowheader")).to_have_count(1)
    expect(table.get_by_role("rowheader")).to_contain_text("journal.example.test")
    page.get_by_role("searchbox", name="Search sites").clear()
    if width <= 800:
        page.evaluate("window.scrollTo(0, 500)")
        primary = page.get_by_role("link", name="Create a website", exact=True).first
        assert (
            primary.evaluate("el => getComputedStyle(el.closest('header')).position")
            == "sticky"
        )
        assert 0 <= primary.bounding_box()["y"] < 230
        page.evaluate("window.scrollTo(0, 0)")
    trigger = page.locator(f'summary[aria-label="Actions for {DOMAIN}"]')
    trigger.click()
    delete = page.get_by_role("button", name=f"Delete {DOMAIN}", exact=True)
    delete.click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    box = dialog.bounding_box()
    if width == 390:
        assert box == {
            "x": 0,
            "y": 0,
            "width": width,
            "height": page.viewport_size["height"],
        }, box
    else:
        assert 0 < box["width"] < width, box
    page.screenshot(path=output / "delete-site-dialog.png")
    expect(dialog.get_by_role("button", name="Cancel")).to_be_focused()
    page.keyboard.press("Tab")
    expect(dialog.get_by_role("textbox")).to_be_focused()
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    expect(delete).to_be_focused()
    if width <= 800:
        page.get_by_role("button", name="Open navigation").click()
        drawer = page.get_by_role("dialog", name="Panel navigation")
        expect(drawer).to_be_visible()
        drawer.screenshot(path=output / "navigation.png")
        drawer.get_by_role("button", name="Close dialog").click()
        page.get_by_role("button", name="Search commands").click()
        command = page.get_by_role("dialog", name="Command palette")
        expect(command.get_by_role("combobox")).to_be_focused()
        dismiss = command.get_by_role("button", name="Close search")
        expect(dismiss).to_have_css("min-height", "44px")
        if width == 390:
            assert command.bounding_box()["height"] == page.viewport_size["height"]
        command.screenshot(path=output / "command-palette.png")
        dismiss.click()
        expect(command).to_have_count(0)


def check_form_action_overlap(bar):
    covered = bar.evaluate(
        """bar => {
          const form = bar.closest('form')
          const footer = bar.getBoundingClientRect()
          return [...form.querySelectorAll('input, select, textarea, label')].filter(field => {
            const box = field.getBoundingClientRect()
            const left = Math.max(box.left, footer.left, 0)
            const right = Math.min(box.right, footer.right, innerWidth)
            const top = Math.max(box.top, footer.top, 0)
            const bottom = Math.min(box.bottom, footer.bottom, innerHeight)
            if (left >= right || top >= bottom) return false
            const stack = document.elementsFromPoint((left + right) / 2, (top + bottom) / 2)
            const fieldIndex = stack.indexOf(field)
            const barIndex = stack.findIndex(el => bar.contains(el))
            return barIndex >= 0 && fieldIndex > barIndex
          }).map(field => field.getAttribute('aria-label') || field.labels?.[0]?.innerText || field.innerText)
        }"""
    )
    assert not covered, f"Form actions cover fields: {covered}"


def check_actions_during_field_scroll(fields, save):
    save.scroll_into_view_if_needed()
    expect(save).to_be_in_viewport(ratio=1)
    position = save.bounding_box()
    fields.evaluate("el => { el.scrollTop = el.scrollHeight }")
    assert fields.evaluate("el => el.scrollTop") > 0
    expect(save).to_be_in_viewport(ratio=1)
    assert save.bounding_box() == position
    check_form_action_overlap(save.locator("xpath=.."))
    save.click(trial=True)
    fields.evaluate("el => { el.scrollTop = 0 }")


def check_dns_editor(page, width, output):
    page.get_by_role("button", name=DOMAIN, exact=True).click()
    fields = page.get_by_role("region", name="Editable DNS records")
    table = page.get_by_role("table", name="Editable DNS records")
    expect(table.get_by_role("row")).to_have_count(3)
    expect(table.get_by_role("textbox", name="Record 1 value")).to_have_value(
        "192.0.2.42"
    )
    expect(table.locator('td[data-label="Value"]').first).to_have_css("display", "grid")
    save = page.get_by_role("button", name="Save records", exact=True)
    check_form_action_overlap(save.locator("xpath=.."))
    table.get_by_role("textbox", name="Record 1 name").click()
    table.get_by_role("combobox", name="Record 1 type").click(trial=True)
    check_actions_during_field_scroll(fields, save)
    page.get_by_role("button", name="Add record").click()
    name = table.get_by_role("textbox", name="Record 3 name")
    name.fill("blog")
    expect(name).to_have_value("blog")
    table.get_by_role("button", name="Remove record 3").click()
    expect(table.get_by_role("row")).to_have_count(3)
    assert measure(page, width)["scroll"] <= width
    fields.evaluate("el => { el.scrollTop = 0 }")
    page.evaluate("window.scrollTo(0, 0)")
    page.screenshot(path=output / "dns-records.png", full_page=True)


def check_notification_editor(page):
    save = page.get_by_role("button", name="Save preferences", exact=True)
    expect(save).to_be_visible()
    fields = page.get_by_role("region", name="Notification preferences")
    check_actions_during_field_scroll(fields, save)
    secret = fields.get_by_label("Signing secret")
    secret.click()
    expect(secret).to_be_focused()
    event = fields.get_by_role("combobox", name="Certificate expiring")
    page.keyboard.press("Tab")
    expect(event).to_be_focused()
    event.click(trial=True)
    event.select_option("disabled")
    expect(event).to_have_value("disabled")
    save.click(trial=True)


def check_ssh_editor(page):
    name = page.get_by_role("textbox", name="Key label")
    name.click()
    expect(name).to_be_focused()
    key = page.get_by_role("textbox", name="OpenSSH Ed25519 public key")
    page.keyboard.press("Tab")
    expect(key).to_be_focused()
    key.click(trial=True)
    page.get_by_role("button", name="Add key", exact=True).click(trial=True)


def check_database_shortcut(page: Page, output: Path) -> None:
    page.get_by_role("link", name=re.compile(r"^Add a database")).click()
    expect(page).to_have_url(re.compile(r"/databases#add-database$"))
    form = page.locator("#add-database")
    expect(form).to_be_focused()
    expect(page.get_by_role("rowheader", name="studio_archive")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollHeight > innerHeight")
    heading = form.get_by_role("heading", name="Add a database")
    account = form.get_by_role("combobox", name="Account")
    for target in (heading, account):
        expect(target).to_be_in_viewport(ratio=1)
        assert target.evaluate(
            """el => {
                const top = Math.max(...Array.from(
                    document.querySelectorAll('.top-bar, [aria-labelledby="databases-title"] > header'),
                    header => header.getBoundingClientRect().bottom,
                ))
                return el.getBoundingClientRect().top >= top
            }"""
        ), f"Databases header obscures {target}"
    page.screenshot(path=output / "databases-shortcut.png")
    account.click(trial=True)
    account.select_option(label="studio")
    expect(form.get_by_role("button", name="Create database")).to_be_enabled()


def main():
    schema, root = map(Path, sys.argv[1:])
    client_paths, admin_paths = pages()
    failures = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        server = FixtureServer(json.loads(schema.read_text()))
        errors = []
        for width, height in [(390, 844), (768, 1024), (1280, 900)]:
            context = browser.new_context(
                viewport={"width": width, "height": height},
                reduced_motion="reduce",
                has_touch=width <= 800,
                color_scheme="light",
                timezone_id="UTC",
            )
            context.route("**/*", server.handle)
            page = context.new_page()
            page.set_default_timeout(5000)
            page.on("pageerror", lambda error: errors.append(str(error)))
            for panel, routes in [("panel", client_paths), ("admin", admin_paths)]:
                if width == 390 and panel == "admin":
                    continue
                if width == 1280:
                    routes = ["/sites"] if panel == "panel" else []
                output = root / f"{panel}-{width}"
                output.mkdir(parents=True, exist_ok=True)
                for path in routes:
                    errors.clear()
                    try:
                        visit(page, server, panel, path)
                        sizes = measure(page, width)
                        assert not errors, errors
                        assert (
                            sizes["scroll"] <= width
                            and not sizes["overflow"]
                            and not sizes["breadcrumbOverlap"]
                        ), sizes
                        assert not sizes["small"] or width > 800, sizes
                        if width <= 800:
                            for bar in page.locator(
                                ".form-action-bar, .sticky-form-actions"
                            ).all():
                                check_form_action_overlap(bar)
                        name = path.strip("/").replace("/", "--") or "overview"
                        page.screenshot(path=output / f"{name}.png", full_page=True)
                        if panel == "panel" and path == "/":
                            check_database_shortcut(page, output)
                        if panel == "panel" and path == "/sites":
                            check_components(page, width, output)
                        if panel == "panel" and path == "/dns":
                            check_dns_editor(page, width, output)
                        if panel == "panel" and path == "/notifications":
                            check_notification_editor(page)
                        if panel == "panel" and path == "/ssh":
                            check_ssh_editor(page)
                    except (AssertionError, PlaywrightError) as error:
                        failures.append((panel, width, path, str(error)))
                        print(failures[-1], flush=True)
            context.close()
    print(
        f"Routes: {len(client_paths)} client and {len(admin_paths)} admin. Failing audits: {len(failures)}"
    )
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
