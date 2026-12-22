"""The lab's disposable loopback API and SQLite data store."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

TENANTS = ("tenant-1", "tenant-2")
WINDOW_SECONDS = 10
MAX_REQUESTS = 3
WEBHOOK_RECOVERY_TICK = 3

SCHEMA = """
CREATE TABLE refresh_sessions (
    tenant TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    rotation_count INTEGER NOT NULL
);
CREATE TABLE quotas (
    tenant TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    PRIMARY KEY (tenant, window_start)
);
CREATE TABLE orders (
    tenant TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    amount INTEGER NOT NULL,
    PRIMARY KEY (tenant, idempotency_key)
);
CREATE TABLE webhook_receipts (
    tenant TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    PRIMARY KEY (tenant, delivery_id)
);
"""


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    code: str
    retry_after: int | None = None


Handler = Callable[[sqlite3.Connection, str, int, Mapping[str, object]], Response]


def refresh(db: sqlite3.Connection, tenant: str, tick: int, data: Mapping[str, object]) -> Response:
    # The lab models a refresh grant using only a fixture generation. It does
    # not issue, sign, accept, or validate production credentials.
    generation = data.get("generation")
    if type(generation) is not int or not 1 <= generation <= 1000:
        return Response(400, "invalid_request")
    changed = db.execute(
        """UPDATE refresh_sessions
           SET generation = generation + 1, expires_at = ?, rotation_count = rotation_count + 1
           WHERE tenant = ? AND generation = ? AND expires_at > ?""",
        (tick + 60, tenant, generation, tick),
    )
    if changed.rowcount != 1:
        return Response(400, "invalid_grant")
    return Response(200, "refresh_rotated")


def usage(db: sqlite3.Connection, tenant: str, tick: int, _: Mapping[str, object]) -> Response:
    window_start = tick - tick % WINDOW_SECONDS
    changed = db.execute(
        """INSERT INTO quotas (tenant, window_start, accepted) VALUES (?, ?, 1)
           ON CONFLICT (tenant, window_start)
           DO UPDATE SET accepted = quotas.accepted + 1 WHERE quotas.accepted < ?""",
        (tenant, window_start, MAX_REQUESTS),
    )
    if changed.rowcount != 1:
        return Response(429, "quota_exceeded", window_start + WINDOW_SECONDS - tick)
    return Response(200, "usage_ok")


def order(db: sqlite3.Connection, tenant: str, _: int, data: Mapping[str, object]) -> Response:
    key, amount = data.get("idempotency_key"), data.get("amount")
    if (
        not isinstance(key, str)
        or not 1 <= len(key) <= 60
        or type(amount) is not int
        or not 1 <= amount <= 10000
    ):
        return Response(400, "invalid_request")
    row = db.execute(
        "SELECT amount FROM orders WHERE tenant = ? AND idempotency_key = ?",
        (tenant, key),
    ).fetchone()
    if row is not None:
        return Response(200, "replayed") if row[0] == amount else Response(409, "idempotency_conflict")
    db.execute("INSERT INTO orders VALUES (?, ?, ?)", (tenant, key, amount))
    return Response(201, "created")


def webhook(db: sqlite3.Connection, tenant: str, tick: int, data: Mapping[str, object]) -> Response:
    delivery = data.get("delivery_id")
    if not isinstance(delivery, str) or not 1 <= len(delivery) <= 60:
        return Response(400, "invalid_request")
    if tick < WEBHOOK_RECOVERY_TICK:
        return Response(503, "delivery_retry", WEBHOOK_RECOVERY_TICK - tick)
    changed = db.execute(
        "INSERT OR IGNORE INTO webhook_receipts VALUES (?, ?)",
        (tenant, delivery),
    )
    if changed.rowcount != 1:
        return Response(200, "delivery_replayed")
    return Response(204, "delivery_accepted")


ROUTES: dict[tuple[str, str], Handler] = {
    ("POST", "/oauth/refresh"): refresh,
    ("GET", "/v1/usage"): usage,
    ("POST", "/v1/orders"): order,
    ("POST", "/v1/webhook"): webhook,
}


class LabServer(ThreadingHTTPServer):
    """Bind an ephemeral port and own all events and state for one case."""

    def __init__(self, database: Path, *, drop_order_response: bool = False) -> None:
        self.database = database
        self.events: list[dict[str, object]] = []
        self.lock = Lock()
        self._drop_order_response = drop_order_response
        super().__init__(("127.0.0.1", 0), LabHandler)

    def record(self, event: dict[str, object]) -> tuple[str, bool]:
        """Log a committed outcome and consume the one-shot lab fault, if set."""
        with self.lock:
            request_id = "req-" + str(len(self.events) + 1)
            drop_response = (
                self._drop_order_response
                and event["route"] == "/v1/orders"
                and event["code"] == "created"
            )
            if drop_response:
                self._drop_order_response = False
                event["response_delivery"] = "dropped"
            self.events.append({"request_id": request_id, **event})
            return request_id, drop_response

    def inspect(self, query: str) -> dict[str, object]:
        # The only callers supply static fixture queries. The read-only mode
        # also prevents a reporting query from changing the incident.
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)) as db:
            return {"query": query, "rows": [list(row) for row in db.execute(query)]}


class LabHandler(BaseHTTPRequestHandler):
    """Dispatch the deliberately small lab surface through a real HTTP socket."""

    server: LabServer

    def do_GET(self) -> None:
        self.dispatch()

    def do_POST(self) -> None:
        self.dispatch()

    def log_message(self, _format: str, *args: object) -> None:
        # Default access logs can echo inbound paths. Record only safe fields.
        return

    def dispatch(self) -> None:
        action = ROUTES.get((self.command, self.path))
        if action is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        tenant = self.headers.get("X-Lab-Tenant")
        tick, response = self.execute(action, tenant)
        event: dict[str, object] = {
            "method": self.command,
            "route": self.path,
            "tenant": tenant if tenant in TENANTS else None,
            "tick": tick,
            "status": response.status,
            "code": response.code,
        }
        if response.retry_after is not None:
            event["retry_after"] = response.retry_after
        request_id, drop_response = self.server.record(event)
        if drop_response:
            # execute() has committed. Close the socket without sending headers.
            self.close_connection = True
            return
        body = b"" if response.status == 204 else json.dumps({"code": response.code}).encode("ascii")
        self.send_response(response.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Request-ID", request_id)
        if response.retry_after is not None:
            self.send_header("Retry-After", str(response.retry_after))
        self.end_headers()
        self.wfile.write(body)

    def execute(self, action: Handler, tenant: str | None) -> tuple[int | None, Response]:
        try:
            tick = int(self.headers.get("X-Lab-Tick", "0"))
            length = int(self.headers.get("Content-Length", "0"))
            if tenant is None or tenant not in TENANTS or not 0 <= tick <= 1000 or not 0 <= length <= 2048:
                raise ValueError
            data = json.loads(self.rfile.read(length)) if length else {}
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, OSError):
            return None, Response(400, "invalid_request")
        with closing(sqlite3.connect(self.server.database, timeout=3.0)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            return tick, action(db, tenant, tick, data)


@contextmanager
def local_service(*, drop_order_response: bool = False) -> Iterator[LabServer]:
    with TemporaryDirectory(prefix="incident-kit-") as directory:
        database = Path(directory) / "lab.sqlite"
        with closing(sqlite3.connect(database)) as db, db:
            db.executescript(SCHEMA)
            db.executemany("INSERT INTO refresh_sessions VALUES (?, 1, 30, 0)", [(tenant,) for tenant in TENANTS])
        with LabServer(database, drop_order_response=drop_order_response) as server:
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join(timeout=2)


def request(
    server: LabServer,
    route: str,
    *,
    tenant: str = "tenant-1",
    tick: int = 1,
    payload: dict[str, object] | None = None,
) -> dict[str, object]:
    port = server.server_port
    headers = {"X-Lab-Tenant": tenant, "X-Lab-Tick": str(tick), "Content-Type": "application/json"}
    outbound = Request(
        f"http://127.0.0.1:{port}{route}",
        data=json.dumps(payload).encode("ascii") if payload is not None else None,
        headers=headers,
    )
    try:
        response = build_opener(ProxyHandler({})).open(outbound, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        response.read()
        result: dict[str, object] = {
            "status": response.status,
            "request_id": response.headers["X-Request-ID"],
        }
        retry_after = response.headers.get("Retry-After")
        if retry_after is not None:
            result["retry_after"] = int(retry_after)
        return result
