"""Reproduce normal API failure modes and preserve the evidence."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from http.client import RemoteDisconnected
from threading import Barrier

from .service import LabServer, local_service, request

REFRESH_CHECK = "SELECT tenant, generation, rotation_count FROM refresh_sessions ORDER BY tenant"
USAGE_CHECK = "SELECT tenant, window_start, accepted FROM quotas ORDER BY tenant, window_start"
ORDERS_CHECK = "SELECT tenant, COUNT(*) AS order_count FROM orders GROUP BY tenant ORDER BY tenant"
WEBHOOK_CHECK = "SELECT tenant, COUNT(*) AS receipts FROM webhook_receipts GROUP BY tenant ORDER BY tenant"

Report = dict[str, object]
Cases = dict[str, tuple[str, str, Callable[[LabServer], dict[str, object]]]]


def run_refresh_race(server: LabServer) -> dict[str, object]:
    gate = Barrier(2)

    def attempt() -> dict[str, object]:
        gate.wait(timeout=3)
        return request(server, "/oauth/refresh", payload={"generation": 1})

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt) for _ in range(2)]
        replies = [pending.result() for pending in futures]
    committed = next(reply for reply in replies if reply["status"] == 200)
    rejected = next(reply for reply in replies if reply["status"] == 400)
    return {
        "committed_request_id": committed["request_id"],
        "rejected_request_id": rejected["request_id"],
        "control_tenant": "tenant-2",
    }


def run_rate_limit(server: LabServer) -> dict[str, object]:
    burst = [request(server, "/v1/usage", tick=2) for _ in range(5)]
    control = request(server, "/v1/usage", tenant="tenant-2", tick=2)
    recovered = request(server, "/v1/usage", tick=10)
    return {
        "burst_statuses": [reply["status"] for reply in burst],
        "retry_after_seconds": [reply["retry_after"] for reply in burst if reply["status"] == 429],
        "control_status": control["status"],
        "post_window_status": recovered["status"],
    }


def run_idempotency_conflict(server: LabServer) -> dict[str, object]:
    payload = {"idempotency_key": "fixture-order", "amount": 5}
    first = request(server, "/v1/orders", payload=payload)
    replay = request(server, "/v1/orders", payload=payload)
    conflict = request(server, "/v1/orders", payload={**payload, "amount": 6})
    control = request(server, "/v1/orders", tenant="tenant-2", payload=payload)
    return {
        "first_status": first["status"],
        "replay_status": replay["status"],
        "conflict_status": conflict["status"],
        "control_status": control["status"],
    }


def run_lost_order_response(server: LabServer) -> dict[str, object]:
    payload = {"idempotency_key": "fixture-order", "amount": 5}
    try:
        request(server, "/v1/orders", payload=payload)
    except RemoteDisconnected:
        committed = server.events[-1]
    else:
        raise RuntimeError("The fixture returned a response instead of closing the connection.")

    counts_after_loss = dict(server.inspect(ORDERS_CHECK)["rows"])
    replay = request(server, "/v1/orders", payload=payload)
    counts_after_replay = dict(server.inspect(ORDERS_CHECK)["rows"])

    # The separate tenant demonstrates the effect of changing the retry key.
    control_tenant = "tenant-2"
    request(server, "/v1/orders", tenant=control_tenant, payload=payload)
    request(
        server,
        "/v1/orders",
        tenant=control_tenant,
        payload={**payload, "idempotency_key": "fixture-new-order"},
    )
    control_counts = dict(server.inspect(ORDERS_CHECK)["rows"])
    return {
        "committed_request_id": committed["request_id"],
        "replay_request_id": replay["request_id"],
        "initial_response_received": False,
        "same_key_retry_status": replay["status"],
        "orders_after_response_loss": counts_after_loss["tenant-1"],
        "orders_after_same_key_retry": counts_after_replay["tenant-1"],
        "control_tenant": control_tenant,
        "control_orders_after_new_key": control_counts[control_tenant],
    }


def run_webhook_retry(server: LabServer) -> dict[str, object]:
    event = {"delivery_id": "fixture-delivery"}
    unavailable = request(server, "/v1/webhook", tick=1, payload=event)
    recovered = request(server, "/v1/webhook", tick=3, payload=event)
    repeated = request(server, "/v1/webhook", tick=4, payload=event)
    return {
        "initial_status": unavailable["status"],
        "retry_after_seconds": unavailable.get("retry_after"),
        "recovery_status": recovered["status"],
        "duplicate_status": repeated["status"],
    }


LIVE_CASES: Cases = {
    "refresh-race": ("Concurrent refresh generation rotation", REFRESH_CHECK, run_refresh_race),
    "rate-limit": ("Tenant burst exceeds a fixed-window quota", USAGE_CHECK, run_rate_limit),
    "idempotency-conflict": ("An idempotency key is reused for different content", ORDERS_CHECK, run_idempotency_conflict),
    "lost-order-response": ("Order commits before the HTTP response is lost", ORDERS_CHECK, run_lost_order_response),
    "webhook-retry": ("A retry after temporary webhook unavailability", WEBHOOK_CHECK, run_webhook_retry),
}
CASE_NAMES = (*LIVE_CASES, "malformed-har")


def har_fixture() -> dict[str, object]:
    return {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://lab.invalid/v1/orders?session=fixture-query-secret",
                        "headers": [{"name": "Authorization", "value": "Bearer fixture-auth-secret"}],
                    },
                    "response": {"status": 409},
                },
                {"request": {"method": "GET", "url": "https://lab.invalid/v1/usage"}, "response": {"status": 200}},
                {"request": {"method": "POST"}, "response": {"status": 429}},
                {"request": {"method": "GET", "url": "https://lab.invalid/"}, "response": {"status": "broken"}},
                "not an object",
            ],
        },
    }


def run_case(name: str) -> Report:
    if name == "malformed-har":
        return {
            "case": name,
            "title": "Malformed HAR evidence with private fields",
            "events": [],
            "sql_checks": [],
            "har": har_fixture(),
        }
    title, query, reproduce = LIVE_CASES[name]
    with local_service(drop_order_response=name == "lost-order-response") as api:
        observations = reproduce(api)
        return {
            "case": name,
            "title": title,
            "events": api.events.copy(),
            "observations": observations,
            "sql_checks": [api.inspect(query)],
        }


def run_cases(selected: str = "all") -> list[Report]:
    names = CASE_NAMES if selected == "all" else (selected,)
    return [run_case(name) for name in names]
