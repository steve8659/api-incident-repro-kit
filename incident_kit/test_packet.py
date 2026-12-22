"""Behavior tests for escalation packet redaction and evidence scope."""

from __future__ import annotations

import json
import unittest

from .packet import build_packet, inspect_har


def _rate_event(
    request_id: str = "req-1",
    tenant: str = "tenant-1",
    outcome: str = "quota_exceeded",
    status: int = 429,
) -> dict[str, object]:
    return {
        "request_id": request_id,
        "tenant": tenant,
        "method": "GET",
        "route": "/v1/usage",
        "status": status,
        "code": outcome,
        "tick": 2,
        "retry_after": 15,
        "headers": {"Authorization": "fixture-secret"},
        "message": "should-not-be-shared",
        "url": "https://example.invalid/v1/usage?token=fixture-secret",
    }


class EscalationPacketTests(unittest.TestCase):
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

    def test_har_distinguishes_malformed_rows_and_preserves_only_counts(self) -> None:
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

    def test_har_review_reports_unreviewed_rows_at_the_processing_limit(self) -> None:
        result = inspect_har({"log": {"entries": ["malformed"] * 1001}})
        self.assertEqual(result["entry_count"], 1001)
        self.assertEqual(result["malformed_entries"], 1000)
        self.assertEqual(result["unreviewed_entries"], 1)


if __name__ == "__main__":
    unittest.main()
