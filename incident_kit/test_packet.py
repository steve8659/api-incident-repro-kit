"""Behavior tests for escalation packet redaction and evidence scope."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from .packet import build_packet, inspect_har
from .scenarios import WEBHOOK_CHECK, run_case


def _rate_event(
    request_id: str = "req-1",
    tenant: str = "tenant-1",
    outcome: str = "quota_exceeded",
    status: int = 429,
    tick: int = 2,
) -> dict[str, object]:
    return {
        "request_id": request_id,
        "tenant": tenant,
        "method": "GET",
        "route": "/v1/usage",
        "status": status,
        "code": outcome,
        "tick": tick,
        "retry_after": 15,
        "headers": {"Authorization": "fixture-secret"},
        "message": "should-not-be-shared",
        "url": "https://example.invalid/v1/usage?token=fixture-secret",
    }


class EscalationPacketTests(unittest.TestCase):
    def test_refresh_race_update_explains_the_rejected_refresh_and_next_action(self) -> None:
        packet = build_packet(run_case("refresh-race"))
        update = packet["customer_update"]
        self.assertIn("One sign-in refresh succeeded, and another for the same account was rejected.", update)
        self.assertIn("Have one worker refresh the sign-in at a time", update)
        self.assertIn("If the next refresh fails, send support the request ID and timestamp.", update)
        self.assertNotIn("fixture requests", update)
        self.assertEqual(packet["engineering"]["impact"]["requests_with_failure"], 1)

    def test_refresh_update_ignores_success_from_another_account_or_attempt(self) -> None:
        rejected = {
            "request_id": "req-1", "tenant": "tenant-1", "method": "POST", "route": "/oauth/refresh",
            "code": "invalid_grant", "status": 400, "tick": 1,
        }
        accepted = {**rejected, "request_id": "req-2", "code": "refresh_rotated", "status": 200}
        for changes in ({"tenant": "tenant-2"}, {"tick": 2}, {"request_id": "req-1"}, {"tick": None}):
            with self.subTest(changes=changes):
                update = build_packet({
                    "case": "refresh-race",
                    "events": [rejected, {**accepted, **changes}],
                })["customer_update"]
                self.assertIn("A sign-in refresh was rejected.", update)
                self.assertNotIn("succeeded", update)

    def test_webhook_update_explains_delay_confirmed_receipt_and_next_action(self) -> None:
        packet = build_packet(run_case("webhook-retry"))
        update = packet["customer_update"]
        self.assertIn("Your webhook delivery was delayed when the receiver was unavailable.", update)
        self.assertIn("after the retry interval and stored one receipt.", update)
        self.assertIn("original delivery ID", update)
        self.assertIn("if the event is still missing after the next retry", update)
        self.assertNotIn("fixture requests", update)
        self.assertEqual(packet["engineering"]["impact"]["requests_with_failure"], 1)

    def test_webhook_update_requires_accepted_retry_and_receipt_for_same_account(self) -> None:
        delayed = {
            "request_id": "req-1", "tenant": "tenant-1", "method": "POST", "route": "/v1/webhook",
            "code": "delivery_retry", "status": 503, "tick": 1, "retry_after": 2,
        }
        accepted = {
            **delayed, "request_id": "req-2", "code": "delivery_accepted", "status": 204, "tick": 3,
        }
        for changes, receipts in (
            ({"tenant": "tenant-2"}, [["tenant-1", 1]]),
            ({"tick": 2}, [["tenant-1", 1]]),
            ({"request_id": "req-1"}, [["tenant-1", 1]]),
            ({"code": "delivery_replayed", "status": 200}, [["tenant-1", 1]]),
            ({}, [["tenant-2", 1]]),
            ({}, []),
        ):
            with self.subTest(changes=changes, receipts=receipts):
                update = build_packet({
                    "case": "webhook-retry",
                    "events": [delayed, {**accepted, **changes}],
                    "sql_checks": [{"query": WEBHOOK_CHECK, "rows": receipts}],
                })["customer_update"]
                self.assertIn("Your webhook delivery was delayed", update)
                self.assertNotIn("accepted a later delivery", update)

    def test_customer_update_omits_internal_rows_and_explicit_secrets(self) -> None:
        packet = build_packet({"case": "rate-limit", "events": [_rate_event()]})
        output = json.dumps(packet)
        self.assertNotIn("fixture-secret", output)
        self.assertNotIn("should-not-be-shared", output)
        self.assertNotIn("Authorization", output)
        self.assertNotIn("req-1", packet["customer_update"])
        event = packet["engineering"]["request_chronology"][0]
        self.assertEqual(event["request_id"], "req-1")
        self.assertEqual(event["retry_after"], 15)
        self.assertEqual(event["route"], "/v1/usage")

    def test_blast_radius_counts_unique_requests_and_controls_separately(self) -> None:
        hit = _rate_event()
        packet = build_packet(
            {
                "case": "rate-limit",
                "affected_tenants": 500,
                "events": [
                    hit,
                    hit.copy(),
                    _rate_event("req-2", "tenant-1"),
                    _rate_event("req-3", "tenant-2", "usage_ok", 200),
                ],
            }
        )
        scope = packet["engineering"]["impact"]
        self.assertEqual(scope["requests_observed"], 3)
        self.assertEqual(scope["requests_with_failure"], 2)
        self.assertEqual(scope["tenants_observed"], 2)
        self.assertEqual(scope["affected_tenants"], 1)

    def test_customer_update_scopes_burst_and_reports_verified_recovery(self) -> None:
        events = [
            _rate_event(f"req-{index}", outcome="usage_ok", status=200)
            for index in range(1, 4)
        ]
        events.extend([
            _rate_event("req-4"),
            _rate_event("req-5"),
            _rate_event("req-6", "tenant-2", "usage_ok", 200),
            _rate_event("req-7", "tenant-1", "usage_ok", 200, tick=17),
        ])
        packet = build_packet({"case": "rate-limit", "events": events})
        update = packet["customer_update"]
        self.assertIn("blocked 2 of 5 requests during the burst", update)
        self.assertIn("succeeded after the retry window", update)
        self.assertIn("Retry-After", update)
        self.assertEqual(packet["engineering"]["impact"]["requests_observed"], 7)

    def test_rate_limit_does_not_credit_other_tenants_or_early_success_as_recovery(self) -> None:
        packet = build_packet({
            "case": "rate-limit",
            "events": [
                _rate_event(),
                _rate_event("req-2", "tenant-2", "usage_ok", 200, tick=20),
                _rate_event("req-3", "tenant-1", "usage_ok", 200, tick=16),
            ],
        })
        self.assertNotIn("succeeded after", packet["customer_update"])

    def test_order_conflict_is_an_expected_rejection(self) -> None:
        packet = build_packet({
            "case": "idempotency-conflict",
            "events": [{
                "request_id": "req-1", "tenant": "tenant-1", "method": "POST",
                "route": "/v1/orders", "status": 409, "code": "idempotency_conflict",
            }],
        })
        impact = packet["engineering"]["impact"]
        self.assertEqual(impact["requests_with_failure"], 0)
        self.assertEqual(impact["requests_with_expected_rejection"], 1)
        self.assertEqual(impact["affected_tenants"], 0)
        self.assertIn("rejected an order request", packet["customer_update"])

    def test_lost_order_response_is_distinct_from_http_failure_and_shows_replay(self) -> None:
        order = {"tenant": "tenant-1", "method": "POST", "route": "/v1/orders"}
        packet = build_packet({
            "case": "lost-order-response",
            "events": [
                {**order, "request_id": "req-1", "status": 201, "code": "created",
                 "response_delivery": "dropped", "idempotency_key": "fixture-private-token"},
                {**order, "request_id": "req-2", "status": 200, "code": "replayed"},
                {**order, "request_id": "req-3", "status": 201, "code": "created",
                 "response_delivery": "fixture-private-token", "tenant": "tenant-2"},
            ],
            "sql_checks": [{
                "query": "SELECT tenant, COUNT(*) AS order_count FROM orders GROUP BY tenant ORDER BY tenant",
                "rows": [["tenant-1", 1], ["tenant-2", 2]],
            }],
        })
        engineering = packet["engineering"]
        self.assertEqual(engineering["impact"]["requests_with_failure"], 0)
        self.assertEqual(engineering["impact"]["requests_with_lost_response"], 1)
        self.assertEqual(engineering["impact"]["affected_tenants"], 1)
        self.assertEqual(engineering["request_chronology"][0]["response_delivery"], "dropped")
        self.assertIn("left one stored order", packet["customer_update"])
        self.assertNotIn("fixture-private-token", json.dumps(packet))

    def test_conflicting_identifiers_and_wrong_outcomes_are_omitted(self) -> None:
        packet = build_packet(
            {
                "case": "rate-limit",
                "events": [
                    _rate_event(),
                    _rate_event(tenant="tenant-2"),
                    _rate_event("req-2", status=200),
                    _rate_event("private@example.invalid"),
                    _rate_event("req-3"),
                ],
            }
        )
        details = packet["engineering"]
        self.assertEqual(details["impact"]["omitted_event_rows"], 4)
        self.assertEqual(details["impact"]["requests_observed"], 1)
        self.assertEqual(details["request_chronology"][0]["request_id"], "req-3")
        self.assertNotIn("private@", json.dumps(packet))

    def test_only_the_case_read_only_query_and_typed_results_are_shared(self) -> None:
        query = "SELECT tenant, window_start, accepted FROM quotas ORDER BY tenant, window_start"
        packet = build_packet(
            {
                "case": "rate-limit",
                "events": [],
                "sql_checks": [
                    {"query": "SELECT private_payload FROM notes", "rows": [["fixture-secret"]]},
                    {"query": query, "rows": [["tenant-1", 0, "fixture-secret"]]},
                    {"query": query, "rows": [("tenant-1", 0, 3)]},
                ],
            }
        )
        self.assertEqual(
            packet["engineering"]["sql_checks"],
            [{"query": query, "rows": [["tenant-1", 0, 3]]}],
        )
        self.assertNotIn("fixture-secret", json.dumps(packet))

    def test_har_any_customer_impact_remains_unverified(self) -> None:
        packet = build_packet({"case": "malformed-har", "har": {"log": {"entries": []}}})
        self.assertEqual(packet["engineering"]["impact"]["customer_impact"], "unverified")


class HarReviewTests(unittest.TestCase):
    def test_har_rejects_missing_entry_array_without_echoing_input(self) -> None:
        result = inspect_har({"log": {"entries": "private-request-body"}})
        self.assertEqual(result["capture_structure"], "invalid")
        self.assertEqual(result["issues"], {"missing_entries_array": 1})
        self.assertNotIn("private-request-body", json.dumps(result))

    def test_har_distinguishes_malformed_rows_without_leaking_capture_fields(self) -> None:
        request = {
            "method": "GET",
            "url": "https://example.invalid/private-path?secret=should-not-leak",
        }
        result = inspect_har(
            {
                "log": {
                    "entries": [
                        {"request": request, "response": {"status": 200, "content": "secret"}},
                        {"request": request, "response": {"status": 0}},
                        {"request": request, "response": {"status": True}},
                        {"request": request, "response": {"status": 200}, "time": float("nan")},
                        {"request": {"method": [], "url": "bad"}, "response": {"status": 200}},
                        "private-capture-value",
                    ]
                }
            }
        )
        self.assertEqual(result["entry_count"], 6)
        self.assertEqual(result["valid_entries"], 2)
        self.assertEqual(result["malformed_entries"], 4)
        self.assertEqual(result["status_counts"], {"0": 1, "200": 1})
        self.assertEqual([row["entry"] for row in result["requests"]], [1, 2])
        self.assertEqual(
            result["issues"],
            {
                "entry_not_object": 1,
                "invalid_request_metadata": 1,
                "invalid_response_status": 1,
                "invalid_time": 1,
            },
        )
        output = json.dumps(result)
        self.assertNotIn("secret", output)
        self.assertNotIn("private", output)

    def test_har_preserves_safe_diagnostics_and_aliases_repeated_request_ids(self) -> None:
        correlation = [{"name": "X-Request-ID", "value": "sensitive-correlation-1"}]
        result = inspect_har({"log": {"entries": [
            {
                "request": {
                    "method": "POST",
                    "url": "https://user:password@fixture.invalid/v1/orders?token=private-query#secret-fragment",
                    "headers": [{"name": "Authorization", "value": "Bearer private-auth"}],
                    "postData": {"text": "private-request-body"},
                },
                "response": {"status": 504, "headers": correlation, "content": {"text": "private-response-body"}},
                "startedDateTime": "2026-12-21T17:39:01.125-06:00",
                "time": 31_000.3,
            },
            {
                "request": {
                    "method": "GET", "url": "https://fixture.invalid/people/private-identifier",
                    "headers": correlation,
                },
                "response": {"status": 429},
                "startedDateTime": "private-invalid-time",
            },
        ]}})
        self.assertEqual(result["requests"], [
            {"entry": 1, "method": "POST", "endpoint": "endpoint-1", "route": "/v1/orders", "status": 504,
             "started_at_utc": "2026-12-21T23:39:01.125000Z", "duration_ms": 31_000.3, "request_alias": "har-1"},
            {"entry": 2, "method": "GET", "endpoint": "endpoint-2", "route": "[redacted]", "status": 429,
             "started_at_utc": None, "duration_ms": None, "request_alias": "har-1"},
        ])
        output = json.dumps(result)
        for private in ("password", "fixture.invalid", "sensitive-correlation", "private-", "secret-fragment"):
            self.assertNotIn(private, output)

    def test_unknown_endpoint_alias_groups_queries_without_exposing_path_or_host(self) -> None:
        urls = (
            "https://internal.invalid/private-user?secret=first",
            "https://internal.invalid:443/private-user?secret=second",
            "https://other.invalid/private-user",
        )
        capture = {"log": {"entries": [
            {"request": {"method": "GET", "url": url}, "response": {"status": 429}} for url in urls
        ]}}
        report = inspect_har(capture)
        self.assertEqual([row["endpoint"] for row in report["requests"]],
                         ["endpoint-1", "endpoint-1", "endpoint-2"])
        self.assertNotIn("private-user", json.dumps(report))
        self.assertNotIn("internal.invalid", json.dumps(report))

    def test_cli_request_id_lookup_is_separate_from_shareable_packet(self) -> None:
        entry = {
            "request": {"method": "GET", "url": "https://internal.invalid/v1/orders",
                        "headers": [{"name": "X-Request-ID", "value": "private-client-id"}]},
            "response": {"status": 500, "headers": [{"name": "X-Request-ID", "value": "private-server-id"}]},
        }
        capture = {"log": {"entries": [entry]}}
        self.assertNotIn("private-server-id", json.dumps(inspect_har(capture)))
        with TemporaryDirectory() as directory:
            path = Path(directory, "capture.har")
            path.write_text(json.dumps(capture))
            command = [sys.executable, "-m", "incident_kit", "--har", str(path), "--request-id", "1"]
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout), {"entry": 1, "request_id": "private-server-id"})
            rejected = subprocess.run(command + ["--output", str(Path(directory, "packet.json"))],
                                      capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertNotIn("private-server-id", rejected.stderr)

    def test_har_malformed_duration_is_counted_without_echoing_input(self) -> None:
        entries = [
            {"request": {"method": "GET", "url": "https://fixture.invalid/v1/orders"},
             "response": {"status": 200}, "time": value}
            for value in (-2, True, float("inf"), "private-timing-value", None)
        ]
        result = inspect_har({"log": {"entries": entries}})
        self.assertEqual(result["issues"], {"invalid_time": 5})
        self.assertEqual(result["requests"], [])
        self.assertNotIn("private-timing-value", json.dumps(result))

    def test_har_cli_reviews_large_capture_and_keeps_failures_after_detail_limit(self) -> None:
        request = {
            "method": "GET", "url": "https://private-host.invalid/account/path?key=private-route",
            "headers": [{"name": "Authorization", "value": "private-auth"}],
        }
        entries = [{"request": request, "response": {"status": 200}}] * 1001
        entries.extend(
            {"request": request, "response": {"status": status}, "time": -1}
            for status in (429, 429, 429, 429, 429, 429, 500, 504)
        )
        entries[0] = {
            "request": request,
            "response": {"status": 200, "content": {"text": "private-body" * 100_000}},
        }
        with TemporaryDirectory() as directory:
            capture = Path(directory, "capture.har")
            capture.write_text(json.dumps({"log": {"entries": entries}}))
            self.assertGreater(capture.stat().st_size, 1024 * 1024)
            result = subprocess.run(
                [sys.executable, "-m", "incident_kit", "--har", str(capture)],
                capture_output=True, text=True, check=True,
            )
        packet, = json.loads(result.stdout)
        self.assertEqual(packet["case"], "har-capture")
        for observed in ("6 HTTP 429", "1 HTTP 500", "1 HTTP 504", "Retry-After"):
            self.assertIn(observed, packet["customer_update"])
        self.assertNotIn("private-", result.stdout)
        evidence = packet["engineering"]["har_review"]
        self.assertEqual(evidence["valid_entries"], 1009)
        self.assertEqual(evidence["omitted_request_rows"], 9)
        self.assertEqual(evidence["requests"][-1]["status"], 504)
        self.assertIsNone(evidence["requests"][-1]["duration_ms"])
        self.assertEqual(evidence["unreviewed_entries"], 0)


if __name__ == "__main__":
    unittest.main()
