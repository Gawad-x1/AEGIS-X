"""Zero-socket in-process ASGI test client for FastAPI routes in restricted sandboxes."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from fastapi import FastAPI


@dataclass(frozen=True)
class AsgiResponse:
    status_code: int
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


class AsgiClient:
    """Drives FastAPI's ASGI3 interface in-process without opening loopback sockets."""

    def __init__(self, app: FastAPI) -> None:
        self._app = app

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> AsgiResponse:
        raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
        hdrs: list[tuple[bytes, bytes]] = [
            (k.lower().encode("ascii"), v.encode("ascii"))
            for k, v in (headers or {}).items()
        ]
        if json_body is not None:
            hdrs.append((b"content-type", b"application/json"))
            hdrs.append((b"content-length", str(len(raw_body)).encode("ascii")))

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": hdrs,
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }

        sent: list[dict[str, Any]] = []
        body_delivered = False

        async def receive() -> dict[str, Any]:
            nonlocal body_delivered
            if not body_delivered:
                body_delivered = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        coro = self._app(scope, receive, send)
        try:
            coro.send(None)
        except StopIteration:
            pass
        else:
            raise RuntimeError("Unexpected async suspension in in-process ASGI call.")

        status_code = next(
            int(msg["status"]) for msg in sent if msg["type"] == "http.response.start"
        )
        payload = b"".join(
            msg.get("body", b"") for msg in sent if msg["type"] == "http.response.body"
        )
        return AsgiResponse(status_code=status_code, body=payload)

    def get(self, path: str, *, headers: dict[str, str] | None = None) -> AsgiResponse:
        return self.request("GET", path, headers=headers)

    def post(
        self,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> AsgiResponse:
        return self.request("POST", path, json_body=json, headers=headers)

    def delete(self, path: str, *, headers: dict[str, str] | None = None) -> AsgiResponse:
        return self.request("DELETE", path, headers=headers)
