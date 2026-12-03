import asyncio
from collections.abc import AsyncIterator

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.types import Message, Scope
from test_client_api import app as client_app
from test_client_api import headers

from lpanel.models import Account, AuditLog
from lpanel.services import files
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
                "entries": [
                    {
                        "name": "a.txt",
                        "kind": "file",
                        "size": 5,
                        "mode": 384,
                        "can_chmod": True,
                    }
                ],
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
            assert response.headers["x-accel-buffering"] == "no"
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


class StalledDownload:
    def __init__(
        self, account: int, token: str, *, on_final_body: bool = False
    ) -> None:
        self.account = account
        self.token = token
        self.on_final_body = on_final_body
        self.stalled = asyncio.Event()
        self.complete = asyncio.Event()
        self.disconnect = asyncio.Event()
        self.request_sent = False

    async def run(self, app: FastAPI) -> None:
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "method": "GET",
            "scheme": "https",
            "path": f"/api/client/files/{self.account}/download",
            "query_string": b"path=a",
            "headers": [
                (b"host", b"panel.example.test"),
                *(
                    (name.lower().encode(), value.encode())
                    for name, value in headers(self.token).items()
                ),
            ],
        }

        async def receive() -> Message:
            if not self.request_sent:
                self.request_sent = True
                return {"type": "http.request", "body": b""}
            await self.disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            if message["type"] == "http.response.start":
                assert message["status"] == 200
            elif message.get("more_body", False) != self.on_final_body:
                self.stalled.set()
                await self.complete.wait()

        await app(scope, receive, send)


def test_download_holds_account_slots_until_completion_or_disconnect(
    file_app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with (
            asyncio.timeout(10),
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=file_app), base_url=CLIENT_ORIGIN
            ) as browser,
            asyncio.TaskGroup() as tasks,
        ):

            async def download(account: int, token: str, expected_status: int) -> None:
                response = await browser.get(
                    f"/api/client/files/{account}/download",
                    params={"path": "a"},
                    headers=headers(token),
                )
                assert response.status_code == expected_status, response.text

            first = StalledDownload(1, "alice")
            second = StalledDownload(1, "alice", on_final_body=True)
            fake_agent.queue_result({"data": "SGVsbG8="})
            first_task = tasks.create_task(first.run(file_app))
            await first.stalled.wait()
            fake_agent.queue_result({"data": "SGVsbG8="})
            second_task = tasks.create_task(second.run(file_app))
            await second.stalled.wait()

            await download(1, "alice", 429)
            await download(1, "bob", 404)
            fake_agent.queue_result({"data": "SGVsbG8="})
            await download(2, "bob", 200)

            first.disconnect.set()
            await first_task
            fake_agent.queue_result({"data": "!"})
            await download(1, "alice", 502)
            fake_agent.queue_result({"data": "SGVsbG8="})
            third = StalledDownload(1, "alice")
            third_task = tasks.create_task(third.run(file_app))
            await third.stalled.wait()
            await download(1, "alice", 429)

            second.complete.set()
            await second_task
            fake_agent.queue_result({"data": "SGVsbG8="})
            await download(1, "alice", 200)
            third.complete.set()
            await third_task

    asyncio.run(exercise())


@pytest.mark.parametrize("limit", ["count", "bytes"])
def test_download_global_budget(
    file_app: FastAPI,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
) -> None:
    if limit == "count":
        monkeypatch.setattr(files, "DOWNLOAD_LIMIT", 2)
    else:
        monkeypatch.setattr(files, "DOWNLOAD_BYTE_LIMIT", TRANSFER_LIMIT + 9)

    async def exercise() -> None:
        async with (
            asyncio.timeout(10),
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=file_app),
                base_url=CLIENT_ORIGIN,
                headers=headers(),
            ) as browser,
            asyncio.TaskGroup() as tasks,
        ):
            first = StalledDownload(1, "alice")
            second = StalledDownload(2, "bob")
            fake_agent.queue_result({"data": "SGVsbG8="})
            first_task = tasks.create_task(first.run(file_app))
            await first.stalled.wait()
            fake_agent.queue_result({"data": "SGVsbG8="})
            second_task = tasks.create_task(second.run(file_app))
            await second.stalled.wait()

            endpoint = "/api/client/files/1/download?path=a"
            assert (await browser.get(endpoint)).status_code == 429
            assert len(fake_agent.calls) == 2
            second.disconnect.set()
            await second_task
            fake_agent.queue_result({"data": "SGVsbG8="})
            assert (await browser.get(endpoint)).content == b"Hello"
            first.complete.set()
            await first_task

    asyncio.run(exercise())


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
            for mode in [0o4755, 0o666, 0o777]:
                assert (
                    await browser.post(
                        base + "/changes",
                        json={"action": "chmod", "path": "a", "mode": mode},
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
