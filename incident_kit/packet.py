"""Derive shareable incident evidence from normalized, local lab reports."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit


_MAX_ROWS = 1000
_REQUEST_ID = re.compile(r"req-[1-9][0-9]{0,7}")
_TENANT_ID = re.compile(r"tenant-[1-9][0-9]{0,7}")
_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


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


def _matches_alias(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _bounded_int(value: object) -> bool:
    return type(value) is int and 0 <= value <= 1_000_000_000


def _project_events(raw: object, case: _Case) -> tuple[list[dict[str, object]], int]:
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


def _is_http_url(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 8192 or any(char.isspace() for char in value):
        return False
    try:
        url = urlsplit(value)
        return url.scheme in {"http", "https"} and bool(url.hostname)
    except ValueError:
        return False


def inspect_har(raw: object) -> dict[str, object]:
    """Validate relevant HAR metadata and return counts without echoing capture fields."""
    log = raw.get("log") if isinstance(raw, Mapping) else None
    entries = log.get("entries") if isinstance(log, Mapping) else None
    if not isinstance(entries, list):
        return {
            "capture_structure": "invalid",
            "entry_count": 0,
            "valid_entries": 0,
            "malformed_entries": 0,
            "unreviewed_entries": 0,
            "issues": {"missing_entries_array": 1},
            "status_counts": {},
        }

    issues: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    for entry in entries[:_MAX_ROWS]:
        if not isinstance(entry, Mapping):
            issues["entry_not_object"] += 1
            continue
        request = entry.get("request")
        response = entry.get("response")
        method = request.get("method") if isinstance(request, Mapping) else None
        if (
            not isinstance(method, str)
            or method not in _HTTP_METHODS
            or not _is_http_url(request.get("url"))
        ):
            issues["invalid_request_metadata"] += 1
            continue
        status = response.get("status") if isinstance(response, Mapping) else None
        if type(status) is not int or (status != 0 and not 100 <= status <= 599):
            issues["invalid_response_status"] += 1
            continue
        time_ms = entry.get("time")
        if "time" in entry and (
            type(time_ms) not in (int, float) or not 0 <= time_ms <= 86_400_000
        ):
            issues["invalid_time"] += 1
            continue
        statuses[str(status)] += 1

    return {
        "capture_structure": "valid",
        "entry_count": len(entries),
        "valid_entries": statuses.total(),
        "malformed_entries": issues.total(),
        "unreviewed_entries": max(0, len(entries) - _MAX_ROWS),
        "issues": dict(sorted(issues.items())),
        "status_counts": dict(sorted(statuses.items())),
    }


def build_packet(report: Mapping[str, object]) -> dict[str, object]:
    """Build separate customer and engineering sections from a supported lab case."""
    case_name = report.get("case")
    if case_name == "malformed-har":
        summary = inspect_har(report.get("har"))
        return {
            "case": case_name,
            "customer_update": (
                "We reviewed the capture metadata. If any entry is malformed, "
                "export a fresh capture with private fields removed, then share it "
                "through the agreed support channel."
            ),
            "engineering": {
                "reproduction": ["Run the malformed-HAR fixture and examine the validation counts."],
                "har_review": summary,
                "impact": {"scope": "capture metadata", "customer_impact": "unverified"},
                "sql_checks": [],
            },
        }
    if not isinstance(case_name, str) or case_name not in _CASES:
        raise ValueError("Unsupported escalation fixture")

    case = _CASES[case_name]
    events, omitted_rows = _project_events(report.get("events"), case)
    failed = [event for event in events if event["status"] >= 400]
    failed_requests = {event["request_id"] for event in failed}
    affected_tenants = {event["tenant"] for event in failed}
    seen_requests = {event["request_id"] for event in events}
    seen_tenants = {event["tenant"] for event in events}
    return {
        "case": case_name,
        "customer_update": (
            f"The local reproduction observed failures on {len(failed_requests)} of "
            f"{len(seen_requests)} fixture requests. {case.customer_action}"
        ),
        "engineering": {
            "reproduction": list(case.reproduction),
            "impact": {
                "scope": "accepted evidence in this local fixture",
                "requests_observed": len(seen_requests),
                "requests_with_failure": len(failed_requests),
                "tenants_observed": len(seen_tenants),
                "affected_tenants": len(affected_tenants),
                "omitted_event_rows": omitted_rows,
            },
            "request_chronology": events,
            "sql_checks": _project_sql(report.get("sql_checks"), case),
        },
    }
