import asyncio

from conftest import FakeAgent
from fastapi import FastAPI
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as client_app

from lpanel.models import Account

app = client_app
ADMIN = "https://admin.example.test"
CLIENT_LOG = "/api/client/sites/2/error-logs"
ADMIN_LOG = "/api/admin/sites/2/error-logs"
ENTRIES = {
    "entries": [{"level": "warn", "text": "<b>Recent warning</b>"}],
    "limited": False,
}


def test_site_log_scope_budgets_and_download(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        transport = ASGITransport(app=app)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers()
            ) as alice,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("bob")
            ) as bob,
            AsyncClient(
                transport=transport, base_url=ADMIN, headers=headers("admin")
            ) as admin,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("admin")
            ) as wrong_host,
        ):
            assert (await wrong_host.get(ADMIN_LOG)).status_code == 403
            assert (await alice.get(CLIENT_LOG)).status_code == 404
            assert (await alice.get(f"{CLIENT_LOG}/download")).status_code == 404
            for query in (
                {"source": "../../passwd"},
                {"kib": 129},
                {"level": "root"},
                {"search": "\n"},
            ):
                assert (await bob.get(CLIENT_LOG, params=query)).status_code == 422
            assert fake_agent.calls == []

            fake_agent.queue_result(ENTRIES)
            result = await bob.get(
                CLIENT_LOG,
                params={
                    "source": "php",
                    "kib": 16,
                    "level": "warn",
                    "search": "recent",
                },
            )
            assert result.json() == ENTRIES
            assert result.headers["cache-control"] == "no-store"
            assert fake_agent.calls[0]["params"] == {
                "user": "bob",
                "domain": "bob.example.test",
                "source": "php",
                "kib": 16,
                "level": "warn",
                "search": "recent",
            }
            fake_agent.queue_result(ENTRIES)
            result = await admin.get(f"{ADMIN_LOG}/download", params={"kib": 1})
            assert result.status_code == 200
            assert result.headers["cache-control"] == "no-store"
            assert result.headers["x-content-type-options"] == "nosniff"
            assert (
                result.headers["content-disposition"]
                == 'attachment; filename="nginx-errors.log"'
            )
            assert result.headers["content-type"].startswith("text/plain")
            assert result.text == "<b>Recent warning</b>\n"

            fake_agent.queue_result(
                {"entries": [{"level": "warn", "text": "x" * 1024}], "limited": False}
            )
            assert (
                await bob.get(f"{CLIENT_LOG}/download", params={"kib": 1})
            ).status_code == 502

    asyncio.run(exercise())


def test_site_log_rechecks_ownership_after_agent_reply(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def transferred() -> dict[str, object]:
        with Session(app.state.db) as db, db.begin():
            db.get_one(Account, 2).owner_user_id = 1
        return {"ok": True, "result": ENTRIES}

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as bob,
        ):
            fake_agent.queue_response(transferred())
            response = await bob.get(CLIENT_LOG)
            assert response.status_code == 404
            assert "Recent warning" not in response.text

    asyncio.run(exercise())
