"""Derive shareable incident evidence from normalized, local lab reports."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit


_MAX_ROWS = 1000
_MAX_HEADERS = 100
_REQUEST_ID = re.compile(r"req-[1-9][0-9]{0,7}")
_TENANT_ID = re.compile(r"tenant-[1-9][0-9]{0,7}")
_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_REQUEST_ID_HEADERS = frozenset({"x-request-id", "request-id", "x-correlation-id"})
_CAPTURE_STATUS_DESCRIPTIONS = {
    "0": "without an HTTP response",
    "401": "HTTP 401 (authentication required)",
    "403": "HTTP 403 (forbidden)",
    "429": "HTTP 429 (rate limiting)",
    "500": "HTTP 500 (server error)",
    "502": "HTTP 502 (bad gateway)",
    "503": "HTTP 503 (service unavailable)",
    "504": "HTTP 504 (gateway timeout)",
}


@dataclass(frozen=True)
class _Case:
    method: str
    route: str
    outcomes: Mapping[str, int]
    reproduction: tuple[str, ...]
    customer_action: str
    query: str
    numeric_columns: int


_CASES = {
    "refresh-race": _Case(
        "POST",
        "/oauth/refresh",
        {"refresh_rotated": 200, "invalid_grant": 400},
        (
            "Start two fixture refresh operations from the same session generation.",
            "Compare the accepted rotation and the rejected reuse in the request chronology.",
            "Query the stored generation and rotation count.",
        ),
        "Let the first refresh finish before retrying. If the session is still expired, sign in again.",
        "SELECT tenant, generation, rotation_count FROM refresh_sessions ORDER BY tenant",
        2,
    ),
    "rate-limit": _Case(
        "GET",
        "/v1/usage",
        {"usage_ok": 200, "quota_exceeded": 429},
        (
            "Send the fixture burst within one deterministic quota window.",
            "Compare responses for that tenant with the isolated control tenant.",
            "Check the accepted count in each stored quota window.",
        ),
        "Pace requests and honor the retry interval before sending another request.",
        "SELECT tenant, window_start, accepted FROM quotas ORDER BY tenant, window_start",
        2,
    ),
    "idempotency-conflict": _Case(
        "POST",
        "/v1/orders",
        {"created": 201, "replayed": 200, "idempotency_conflict": 409},
        (
            "Create a fixture order and repeat the same operation with the same key.",
            "Reuse the fixture key with changed order details and compare the response.",
            "Check the number of orders stored for each fixture tenant.",
        ),
        "Reuse the original key only for a retry of the same operation. Use a new key for a new order.",
        "SELECT tenant, COUNT(*) AS order_count FROM orders GROUP BY tenant ORDER BY tenant",
        1,
    ),
    "lost-order-response": _Case(
        "POST",
        "/v1/orders",
        {"created": 201, "replayed": 200},
        (
            "Commit a fixture order and close the connection before delivering the response.",
            "Retry with the original idempotency key and match the replay to the committed order.",
            "Use a different key in the control tenant and compare the persisted order counts.",
        ),
        "Reuse the original idempotency key for this order. If the retry fails, share the first attempt's timestamp "
        "and any request ID you received.",
        "SELECT tenant, COUNT(*) AS order_count FROM orders GROUP BY tenant ORDER BY tenant",
        1,
    ),
    "webhook-retry": _Case(
        "POST",
        "/v1/webhook",
        {"delivery_retry": 503, "delivery_accepted": 204, "delivery_replayed": 200},
        (
            "Send the fixture delivery while the receiver is unavailable.",
            "Retry the same delivery after recovery and compare it with the subsequent replay.",
            "Check the stored receipt count by tenant.",
        ),
        "Allow the delivery to retry with the original delivery identifier after the receiver recovers.",
        "SELECT tenant, COUNT(*) AS receipts FROM webhook_receipts GROUP BY tenant ORDER BY tenant",
        1,
    ),
}
_HAR_ROUTES = frozenset(case.route for case in _CASES.values())


def _matches_alias(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _bounded_int(value: object) -> bool:
    return type(value) is int and 0 <= value <= 1_000_000_000


def _project_events(
    raw: object, case: _Case, *, include_delivery: bool = False
) -> tuple[list[dict[str, object]], int]:
    events = raw if isinstance(raw, list) else []
    projected: list[dict[str, object]] = []
    tenants_by_request: dict[str, set[str]] = {}
    for event in events[:_MAX_ROWS]:
        if not isinstance(event, Mapping):
            continue
        code, status = event.get("code"), event.get("status")
        request_id, tenant = event.get("request_id"), event.get("tenant")
        if (
            event.get("method") != case.method
            or event.get("route") != case.route
            or not isinstance(code, str)
            or not _bounded_int(status)
            or case.outcomes.get(code) != status
            or not _matches_alias(request_id, _REQUEST_ID)
            or not _matches_alias(tenant, _TENANT_ID)
        ):
            continue
        tenants_by_request.setdefault(request_id, set()).add(tenant)
        selected = {
            "request_id": request_id,
            "tenant": tenant,
            "method": case.method,
            "route": case.route,
            "code": code,
            "status": status,
        }
        for field in ("tick", "retry_after"):
            value = event.get(field)
            if _bounded_int(value):
                selected[field] = value
        if include_delivery and code == "created" and event.get("response_delivery") == "dropped":
            selected["response_delivery"] = "dropped"
        projected.append(selected)
    unambiguous = [
        event for event in projected if len(tenants_by_request[event["request_id"]]) == 1
    ]
    return unambiguous, len(events) - len(unambiguous)


def _project_sql(raw: object, case: _Case) -> list[dict[str, object]]:
    if not isinstance(raw, list):
        return []
    for check in raw[:_MAX_ROWS]:
        if not isinstance(check, Mapping) or check.get("query") != case.query:
            continue
        rows = check.get("rows")
        if not isinstance(rows, list) or len(rows) > _MAX_ROWS:
            continue
        if all(
            isinstance(row, (list, tuple))
            and len(row) == case.numeric_columns + 1
            and _matches_alias(row[0], _TENANT_ID)
            and all(_bounded_int(value) for value in row[1:])
            for row in rows
        ):
            return [{"query": case.query, "rows": [list(row) for row in rows]}]
    return []


def _http_endpoint(value: object) -> tuple[str, str, int, str] | None:
    if not isinstance(value, str) or len(value) > 8192 or any(char.isspace() for char in value):
        return None
    try:
        url = urlsplit(value)
        if url.scheme in {"http", "https"} and url.hostname:
            port = url.port
            default_port = 443 if url.scheme == "https" else 80
            return url.scheme, url.hostname, port if port is not None else default_port, url.path or "/"
    except ValueError:
        return None
    return None


def _har_start_time(value: object) -> str | None:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})",
        value,
    ):
        return None
    try:
        stamp = datetime.fromisoformat(value).astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None
    return stamp.isoformat().replace("+00:00", "Z")


def _har_request_id(headers: object) -> str | None:
    if not isinstance(headers, list):
        return None
    for header in headers[:_MAX_HEADERS]:
        if not isinstance(header, Mapping):
            continue
        name, value = header.get("name"), header.get("value")
        if (
            isinstance(name, str)
            and name.lower() in _REQUEST_ID_HEADERS
            and isinstance(value, str)
            and 0 < len(value) <= 256
            and value.isprintable()
            and not value.isspace()
        ):
            return value
    return None


def _har_entries(raw: object) -> list | None:
    log = raw.get("log") if isinstance(raw, Mapping) else None
    entries = log.get("entries") if isinstance(log, Mapping) else None
    return entries if isinstance(entries, list) else None


def _request_id_for_entry(entry: Mapping) -> str | None:
    request, response = entry.get("request"), entry.get("response")
    response_id = _har_request_id(response.get("headers")) if isinstance(response, Mapping) else None
    return response_id or (_har_request_id(request.get("headers")) if isinstance(request, Mapping) else None)


def request_id_for_har_entry(raw: object, index: int) -> str | None:
    """Look up one identifier in the original local capture."""
    entries = _har_entries(raw)
    if entries is None or not 1 <= index <= len(entries):
        return None
    entry = entries[index - 1]
    return _request_id_for_entry(entry) if isinstance(entry, Mapping) else None


def inspect_har(raw: object) -> dict[str, object]:
    """Summarize bounded HAR metadata and alias identifiers within this capture only."""
    entries = _har_entries(raw)
    if entries is None:
        return {
            "capture_structure": "invalid",
            "entry_count": 0,
            "valid_entries": 0,
            "malformed_entries": 0,
            "unreviewed_entries": 0,
            "omitted_request_rows": 0,
            "issues": {"missing_entries_array": 1},
            "status_counts": {},
            "requests": [],
        }

    issues: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    aliases: dict[str, str] = {}
    endpoints: dict[tuple[str, str, int, str], str] = {}
    failures: list[dict[str, object]] = []
    other: list[dict[str, object]] = []
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, Mapping):
            issues["entry_not_object"] += 1
            continue
        request = entry.get("request")
        response = entry.get("response")
        if not isinstance(request, Mapping):
            issues["invalid_request_metadata"] += 1
            continue
        method = request.get("method")
        endpoint = _http_endpoint(request.get("url"))
        if (
            not isinstance(method, str)
            or method not in _HTTP_METHODS
            or endpoint is None
        ):
            issues["invalid_request_metadata"] += 1
            continue
        if not isinstance(response, Mapping):
            issues["invalid_response_status"] += 1
            continue
        status = response.get("status")
        if type(status) is not int or (status != 0 and not 100 <= status <= 599):
            issues["invalid_response_status"] += 1
            continue
        time_ms = entry.get("time")
        if type(time_ms) in (int, float) and time_ms == -1:
            time_ms = None  # Browser exporters can use -1 for unavailable timing.
        elif "time" in entry and (
            type(time_ms) not in (int, float) or not 0 <= time_ms <= 86_400_000
        ):
            issues["invalid_time"] += 1
            continue
        statuses[str(status)] += 1
        details = failures if status == 0 or status >= 400 else other
        if len(details) == _MAX_ROWS:
            continue
        path = endpoint[3]
        row = {
            "entry": index,
            "method": method,
            "endpoint": endpoints.setdefault(endpoint, f"endpoint-{len(endpoints) + 1}"),
            "route": path if path in _HAR_ROUTES else "[redacted]",
            "started_at_utc": _har_start_time(entry.get("startedDateTime")),
            "status": status,
            "duration_ms": time_ms,
        }
        request_id = _request_id_for_entry(entry)
        if request_id is not None:
            row["request_alias"] = aliases.setdefault(request_id, f"har-{len(aliases) + 1}")
        details.append(row)

    requests = sorted(failures + other[:_MAX_ROWS - len(failures)], key=lambda row: row["entry"])
    return {
        "capture_structure": "valid",
        "entry_count": len(entries),
        "valid_entries": statuses.total(),
        "malformed_entries": issues.total(),
        "unreviewed_entries": 0,
        "omitted_request_rows": statuses.total() - len(requests),
        "issues": dict(sorted(issues.items())),
        "status_counts": dict(sorted(statuses.items())),
        "requests": requests,
    }


def _har_update(summary: dict[str, object]) -> str:
    if not summary["valid_entries"]:
        return (
            "The capture had no usable request and response entries. "
            "Record the affected action in a fresh capture and share it through the agreed support channel."
        )

    counts = summary["status_counts"]
    outcomes = [
        f"{count} {_CAPTURE_STATUS_DESCRIPTIONS.get(code, f'HTTP {code}')}"
        for code, count in counts.items()
        if code == "0" or int(code) >= 400
    ]
    update = f"We reviewed {summary['valid_entries']} usable requests in the capture."
    if outcomes:
        update += " Observed responses included " + ", ".join(outcomes) + "."
    else:
        update += " The usable entries show no HTTP errors or missing responses."
    if "429" in counts:
        update += " Pace repeat requests and honor Retry-After when the service supplies it."
    if any(int(code) >= 500 for code in counts) or "0" in counts:
        update += " Send the failed request times and any request IDs to support for server-side correlation."
    if summary["malformed_entries"]:
        update += f" {summary['malformed_entries']} capture entries lacked usable metadata."
    return update


def _rate_limit_update(events: list[dict[str, object]], blocked: list[dict[str, object]]) -> str:
    guidance = "Wait for the Retry-After interval before retrying. Share request IDs with support if limiting continues."
    if not blocked:
        return f"The supplied evidence shows no rate-limited requests. {guidance}"

    affected = {(event["tenant"], event.get("tick")) for event in blocked}
    blocked_count = len({event["request_id"] for event in blocked})
    if len(affected) != 1:
        return f"The rate limit blocked {blocked_count} requests in the observed bursts. {guidance}"

    tenant, tick = next(iter(affected))
    if not isinstance(tick, int):
        return f"The rate limit blocked {blocked_count} requests for the affected tenant. {guidance}"

    burst_count = len({
        event["request_id"] for event in events if event["tenant"] == tenant and event.get("tick") == tick
    })
    retry_after = [event["retry_after"] for event in blocked if _bounded_int(event.get("retry_after"))]
    recovery = ""
    if len(retry_after) == len(blocked):
        retry_at = tick + max(retry_after)
        if any(
            event["tenant"] == tenant
            and event["code"] == "usage_ok"
            and isinstance(event.get("tick"), int)
            and event["tick"] > tick
            and event["tick"] >= retry_at
            for event in events
        ):
            recovery = " A later request from the same tenant succeeded after the retry window."
    return f"The rate limit blocked {blocked_count} of {burst_count} requests during the burst.{recovery} {guidance}"


def _refresh_race_update(events: list[dict[str, object]], rejected: list[dict[str, object]]) -> str:
    guidance = (
        "Have one worker refresh the sign-in at a time and let the others use the updated credentials. "
        "If the next refresh fails, send support the request ID and timestamp."
    )
    if not rejected:
        return f"The available evidence shows no rejected sign-in refresh. {guidance}"

    affected_windows = {
        (event["tenant"], event["tick"]) for event in rejected if "tick" in event
    }
    rejected_ids = {event["request_id"] for event in rejected}
    if any(
        event["code"] == "refresh_rotated"
        and (event["tenant"], event.get("tick")) in affected_windows
        and event["request_id"] not in rejected_ids
        for event in events
    ):
        return f"One sign-in refresh succeeded, and another for the same account was rejected. {guidance}"

    return f"A sign-in refresh was rejected. {guidance}"


def _webhook_retry_update(
    events: list[dict[str, object]], delayed: list[dict[str, object]], sql_checks: list[dict[str, object]]
) -> str:
    guidance = (
        "Let the webhook retry with its original delivery ID, and send that ID and the failed request's "
        "timestamp to support if the event is still missing after the next retry."
    )
    if not delayed:
        return f"The available evidence shows no webhook attempts rejected for retry. {guidance}"

    update = "Your webhook delivery was delayed when the receiver was unavailable."
    tenant = delayed[0]["tenant"]
    deadlines: list[int] = []
    for event in delayed:
        tick, wait = event.get("tick"), event.get("retry_after")
        if event["tenant"] != tenant or not isinstance(tick, int) or not isinstance(wait, int):
            return f"{update} {guidance}"
        deadlines.append(tick + max(1, wait))

    delayed_ids = {event["request_id"] for event in delayed}
    retry_at = max(deadlines)
    accepted_after_retry = any(
        event["code"] == "delivery_accepted"
        and event["tenant"] == tenant
        and event["request_id"] not in delayed_ids
        and isinstance(event.get("tick"), int)
        and event["tick"] >= retry_at
        for event in events
    )
    receipt_counts = [row[1] for row in sql_checks[0]["rows"] if row[0] == tenant] if sql_checks else []
    if accepted_after_retry and receipt_counts == [1]:
        update += (
            " The receiver accepted a later delivery for the same account after the retry interval "
            "and stored one receipt."
        )
    return f"{update} {guidance}"


def _lost_order_update(
    events: list[dict[str, object]], sql_checks: list[dict[str, object]], guidance: str
) -> str:
    for index, event in enumerate(events):
        if event.get("response_delivery") != "dropped":
            continue
        tenant = event["tenant"]
        detail = "The order committed, but its response was lost before reaching the client."
        if (
            any(row["tenant"] == tenant and row["code"] == "replayed" for row in events[index + 1:])
            and sql_checks
            and sql_checks[0]["rows"].count([tenant, 1]) == 1
            and sum(row[0] == tenant for row in sql_checks[0]["rows"]) == 1
        ):
            detail += " The API recognized the same-key retry as a replay and left one stored order."
        return f"{detail} {guidance}"
    return f"The supplied evidence does not confirm a lost order response. {guidance}"


def build_packet(report: Mapping[str, object]) -> dict[str, object]:
    """Build separate customer and engineering sections from a supported lab case."""
    case_name = report.get("case")
    if case_name in ("malformed-har", "har-capture"):
        summary = inspect_har(report.get("har"))
        return {
            "case": case_name,
            "customer_update": _har_update(summary),
            "engineering": {
                "reproduction": ["Review the failed entry numbers in the local capture and correlate "
                                 "their timestamps and request IDs with service logs."],
                "har_review": summary,
                "impact": {"scope": "capture metadata", "customer_impact": "unverified"},
                "sql_checks": [],
            },
        }
    if not isinstance(case_name, str) or case_name not in _CASES:
        raise ValueError("Unsupported escalation fixture")

    case = _CASES[case_name]
    events, omitted_rows = _project_events(
        report.get("events"), case, include_delivery=case_name == "lost-order-response"
    )
    contract_rejections = {event["request_id"] for event in events if event["code"] == "idempotency_conflict"}
    failed = [event for event in events if event["status"] >= 400 and event["code"] != "idempotency_conflict"]
    dropped = [event for event in events if event.get("response_delivery") == "dropped"]
    failed_requests = {event["request_id"] for event in failed}
    affected_tenants = {event["tenant"] for event in failed + dropped}
    seen_requests = {event["request_id"] for event in events}
    seen_tenants = {event["tenant"] for event in events}
    sql_checks = _project_sql(report.get("sql_checks"), case)
    if case_name == "rate-limit":
        customer_update = _rate_limit_update(events, failed)
    elif case_name == "refresh-race":
        customer_update = _refresh_race_update(events, failed)
    elif case_name == "webhook-retry":
        customer_update = _webhook_retry_update(events, failed, sql_checks)
    elif case_name == "lost-order-response":
        customer_update = _lost_order_update(events, sql_checks, case.customer_action)
    elif contract_rejections:
        customer_update = (
            "The API rejected an order request that reused a key with different order details. "
            f"{case.customer_action} Share both request IDs with support if the conflict persists."
        )
    else:
        customer_update = (
            f"The local reproduction observed failures on {len(failed_requests)} of "
            f"{len(seen_requests)} fixture requests. {case.customer_action}"
        )
    return {
        "case": case_name,
        "customer_update": customer_update,
        "engineering": {
            "reproduction": list(case.reproduction),
            "impact": {
                "scope": "accepted evidence in this local fixture",
                "requests_observed": len(seen_requests),
                "requests_with_failure": len(failed_requests),
                "requests_with_expected_rejection": len(contract_rejections),
                "requests_with_lost_response": len({event["request_id"] for event in dropped}),
                "tenants_observed": len(seen_tenants),
                "affected_tenants": len(affected_tenants),
                "omitted_event_rows": omitted_rows,
            },
            "request_chronology": events,
            "sql_checks": sql_checks,
        },
    }
