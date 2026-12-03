import asyncio
from collections.abc import AsyncIterator

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import app as client_app
from test_client_api import headers

from lpanel.models import Account, AuditLog
from lpanel.services.files import TRANSFER_LIMIT

CLIENT_ORIGIN = "https://panel.example.test"
ADMIN_ORIGIN = "https://admin.example.test"
BINARY = {"Content-Type": "application/octet-stream"}
REVISION = "a" * 64
file_app = client_app


@pytest.mark.parametrize(
    ("role", "origin", "token"),
    [
        ("client", CLIENT_ORIGIN, "alice"),
        ("admin", ADMIN_ORIGIN, "admin"),
    ],
)
def test_file_operations(
    file_app: FastAPI, fake_agent: FakeAgent, role: str, origin: str, token: str
) -> None:
    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=file_app),
                base_url=origin,
                headers=headers(token),
            ) as browser,
        ):
            base = f"/api/{role}/files/1"
            listing = await browser.get(f"/api/{role}/files/accounts")
            assert listing.json() == (
                [{"id": "1", "username": "alice"}, {"id": "2", "username": "bob"}]
                if role == "admin"
                else [{"id": "1", "username": "alice"}]
            )
            page = {
                "entries": [{"name": "a.txt", "kind": "file", "size": 5, "mode": 384}],
                "next": "a.txt",
            }
            fake_agent.queue_result(page)
            response = await browser.get(
                base + "/entries", params={"path": "web", "after": "a"}
            )
            assert response.json() == page
            assert fake_agent.calls[-1]["params"] == {
                "action": "browse",
                "user": "alice",
                "path": "web",
                "after": "a",
            }

            fake_agent.queue_result({"text": "Hello", "revision": REVISION})
            response = await browser.get(base + "/text", params={"path": "a.txt"})
            assert response.json() == {"text": "Hello", "revision": REVISION}
            assert response.headers["cache-control"] == "no-store"
            assert fake_agent.calls[-1]["params"]["action"] == "read_text"
            fake_agent.queue_result({"data": "SGVsbG8="})
            response = await browser.get(
                base + "/download", params={"path": "web/café.txt"}
            )
            assert response.content == b"Hello"
            assert response.headers["cache-control"] == "no-store"
            assert (
                response.headers["content-disposition"]
                == "attachment; filename*=UTF-8''caf%C3%A9.txt"
            )
            assert fake_agent.calls[-1]["params"]["action"] == "download"

            changes = [
                {"action": "create", "path": "a.txt", "directory": False},
                {"action": "create", "path": "dir", "directory": True},
                {"action": "move", "path": "a.txt", "destination": "b.txt"},
                {"action": "move", "path": "b.txt", "destination": "dir/b.txt"},
                {"action": "copy", "path": "dir", "destination": "copy"},
                {
                    "action": "write_text",
                    "path": "b.txt",
                    "text": "secret contents",
                    "revision": REVISION,
                },
                {"action": "chmod", "path": "b.txt", "mode": 0o640},
                {
                    "action": "compress",
                    "path": "dir",
                    "destination": "dir.zip",
                    "format": "zip",
                },
                {
                    "action": "extract",
                    "path": "dir.tar.gz",
                    "destination": "out",
                    "format": "tar_gz",
                },
                {"action": "delete", "path": "dir"},
            ]
            for change in changes:
                fake_agent.queue_result({})
                response = await browser.post(base + "/changes", json=change)
                assert response.status_code == 204, response.text
                assert fake_agent.calls[-1]["params"] == {**change, "user": "alice"}
                assert fake_agent.file_transfers[-1] == b"\x01\x01"

            async def chunks() -> AsyncIterator[bytes]:
                yield b"\x00first"
                yield b"second\x01"

            fake_agent.queue_result({})
            response = await browser.put(
                base + "/upload",
                params={"path": "bin", "size": 13},
                content=chunks(),
                headers=BINARY,
            )
            assert response.status_code == 204, response.text
            assert fake_agent.calls[-1]["params"] == {
                "action": "upload",
                "path": "bin",
                "size": 13,
                "user": "alice",
            }
            assert fake_agent.file_transfers[-1] == b"\x01\x00firstsecond\x01\x01"

    asyncio.run(exercise())
    with Session(file_app.state.db) as db:
        entries = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [entry.action for entry in entries] == [
            "files.create",
            "files.create",
            "files.move",
            "files.move",
            "files.copy",
            "files.write_text",
            "files.chmod",
            "files.compress",
            "files.extract",
            "files.delete",
            "files.upload",
        ]
        assert all(entry.target == "account:1" for entry in entries)
        assert all("secret contents" not in str(entry.details) for entry in entries)


def test_access_checks_and_limits(file_app: FastAPI, fake_agent: FakeAgent) -> None:
    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=file_app),
                base_url=CLIENT_ORIGIN,
                headers=headers(),
            ) as browser,
        ):
            base = "/api/client/files/1"
            assert (await browser.get("/api/admin/files/1/entries")).status_code == 403
            assert (
                await browser.get(
                    CLIENT_ORIGIN + "/api/admin/files/2/entries",
                    headers=headers("admin"),
                )
            ).status_code in {401, 403}
            assert (
                await browser.get(
                    ADMIN_ORIGIN + "/api/admin/files/2/entries", headers=headers()
                )
            ).status_code in {401, 403}
            for endpoint, params in [
                ("entries", {}),
                ("text", {"path": "a"}),
                ("download", {"path": "a"}),
            ]:
                assert (
                    await browser.get(f"/api/client/files/2/{endpoint}", params=params)
                ).status_code == 404
            delete = {"action": "delete", "path": "a"}
            assert (
                await browser.post("/api/client/files/2/changes", json=delete)
            ).status_code == 404
            assert (
                await browser.put(
                    "/api/client/files/2/upload",
                    params={"path": "a", "size": 0},
                    content=b"",
                    headers=BINARY,
                )
            ).status_code == 404
            assert (
                await browser.post(
                    base + "/changes", json=delete, headers={"X-CSRF-Token": "wrong"}
                )
            ).status_code == 403
            assert (
                await browser.put(
                    base + "/upload",
                    params={"path": "a", "size": 0},
                    content=b"",
                    headers={**BINARY, "X-CSRF-Token": "wrong"},
                )
            ).status_code == 403
            assert (
                await browser.post(
                    base + "/changes",
                    json={"action": "chmod", "path": "a", "mode": 0o4755},
                )
            ).status_code == 422
            assert (
                await browser.post(base + "/changes", json={**delete, "user": "bob"})
            ).status_code == 422
            assert (
                await browser.put(
                    base + "/upload",
                    params={"path": "a", "size": TRANSFER_LIMIT + 1},
                    content=b"",
                    headers=BINARY,
                )
            ).status_code == 422
            assert (
                await browser.put(
                    base + "/upload",
                    params={"path": "a", "size": 4},
                    content=b"x",
                    headers=BINARY,
                )
            ).status_code == 400
            assert not fake_agent.calls

            async def extra() -> AsyncIterator[bytes]:
                yield b"first"
                yield b"extra"

            response = await browser.put(
                base + "/upload",
                params={"path": "a", "size": 5},
                content=extra(),
                headers=BINARY,
            )
            assert response.status_code == 413
            for _ in range(10):
                if fake_agent.file_transfers:
                    break
                await asyncio.sleep(0.01)
            assert fake_agent.file_transfers == [b"\x01first"]

            with Session(file_app.state.db) as db, db.begin():
                account = db.get(Account, 1)
                assert account is not None
                account.status = "suspended"
            assert (await browser.get(base + "/entries")).status_code == 409
            assert len(fake_agent.calls) == 1

    asyncio.run(exercise())


def test_edit_requires_a_revision_and_reports_stale_conflicts(
    file_app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=file_app),
                base_url=CLIENT_ORIGIN,
                headers=headers(),
            ) as browser,
        ):
            endpoint = "/api/client/files/1/changes"
            edit = {"action": "write_text", "path": "draft", "text": "edited"}
            assert (await browser.post(endpoint, json=edit)).status_code == 422
            assert (
                await browser.post(endpoint, json={**edit, "revision": "invalid"})
            ).status_code == 422
            assert not fake_agent.calls

            fake_agent.queue_error("conflict", "File changed since it was opened.")
            response = await browser.post(endpoint, json={**edit, "revision": REVISION})
            assert response.status_code == 409
            assert response.json()["detail"] == "File changed since it was opened."
            assert fake_agent.calls[-1]["params"]["revision"] == REVISION

    asyncio.run(exercise())


def test_upload_rejections_do_not_read_any_body_chunks(
    file_app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def body() -> AsyncIterator[bytes]:
        pytest.fail("Rejected upload attempted to read the body")
        yield b"data"

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=file_app), base_url=CLIENT_ORIGIN
            ) as browser,
        ):
            for account, size, request_headers, status in [
                (1, 4, BINARY, 401),
                (1, 4, {**headers(), **BINARY, "X-CSRF-Token": "wrong"}, 403),
                (2, 4, {**headers(), **BINARY}, 404),
                (1, TRANSFER_LIMIT + 1, {**headers(), **BINARY}, 422),
                (1, 4, {**headers(), **BINARY, "Content-Length": "3"}, 400),
            ]:
                response = await browser.put(
                    f"/api/client/files/{account}/upload",
                    params={"path": "file", "size": size},
                    headers=request_headers,
                    content=body(),
                )
                assert response.status_code == status, response.text
            assert not fake_agent.calls

    asyncio.run(exercise())
