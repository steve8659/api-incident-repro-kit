"""Exercise the loopback API, database evidence, and CLI as a caller."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from .packet import build_packet
from .scenarios import REFRESH_CHECK, run_case
from .service import local_service, request


class ScenarioTests(unittest.TestCase):
    def test_only_one_concurrent_refresh_rotates_the_session(self) -> None:
        result = run_case("refresh-race")
        self.assertCountEqual([row["status"] for row in result["events"]], [200, 400])
        self.assertEqual(result["sql_checks"][0]["rows"], [["tenant-1", 2, 1], ["tenant-2", 1, 0]])
        event_ids = {row["request_id"] for row in result["events"]}
        self.assertEqual(event_ids, {"req-1", "req-2"})
        self.assertEqual(set(result["observations"].values()) & event_ids, event_ids)

    def test_an_expired_refresh_is_rejected_without_rotating(self) -> None:
        with local_service() as server:
            response = request(server, "/oauth/refresh", payload={"generation": 1}, tick=30)
            self.assertEqual(response["status"], 400)
            self.assertEqual(server.inspect(REFRESH_CHECK)["rows"][0], ["tenant-1", 1, 0])

    def test_quota_refill_allows_the_request_after_retry_after(self) -> None:
        result = run_case("rate-limit")
        self.assertEqual(result["observations"]["burst_statuses"], [200, 200, 200, 429, 429])
        self.assertEqual(result["observations"]["retry_after_seconds"], [8, 8])
        self.assertEqual(result["observations"]["post_window_status"], 200)
        self.assertEqual(result["sql_checks"][0]["rows"], [["tenant-1", 0, 3], ["tenant-1", 10, 1], ["tenant-2", 0, 1]])

    def test_idempotent_retries_create_one_row_per_tenant(self) -> None:
        result = run_case("idempotency-conflict")
        self.assertEqual([row["status"] for row in result["events"]], [201, 200, 409, 201])
        self.assertEqual(result["sql_checks"][0]["rows"], [["tenant-1", 1], ["tenant-2", 1]])
        self.assertNotIn("fixture-order", json.dumps(build_packet(result)))

    def test_order_response_lost_after_commit_replays_without_a_second_order(self) -> None:
        result = run_case("lost-order-response")
        observations = result["observations"]
        self.assertFalse(observations["initial_response_received"])
        self.assertEqual(observations["orders_after_response_loss"], 1)
        self.assertEqual(observations["same_key_retry_status"], 200)
        self.assertEqual(observations["orders_after_same_key_retry"], 1)
        self.assertEqual(observations["control_orders_after_new_key"], 2)
        committed, replayed, first_control, second_control = result["events"]
        self.assertEqual(committed["request_id"], observations["committed_request_id"])
        self.assertEqual(committed["response_delivery"], "dropped")
        self.assertEqual(committed["status"], 201)
        self.assertEqual(committed["code"], "created")
        self.assertEqual(replayed["request_id"], observations["replay_request_id"])
        self.assertEqual(replayed["tenant"], committed["tenant"])
        self.assertEqual(replayed["code"], "replayed")
        for event in (first_control, second_control):
            self.assertEqual(event["tenant"], observations["control_tenant"])
            self.assertEqual(event["code"], "created")
            self.assertNotIn("response_delivery", event)
        self.assertEqual(result["sql_checks"][0]["rows"], [["tenant-1", 1], ["tenant-2", 2]])

    def test_webhook_retry_and_replay_commit_one_receipt(self) -> None:
        result = run_case("webhook-retry")
        self.assertEqual([row["status"] for row in result["events"]], [503, 204, 200])
        self.assertEqual(result["observations"]["retry_after_seconds"], 2)
        self.assertEqual(result["sql_checks"][0]["rows"], [["tenant-1", 1]])

    def test_malformed_har_retains_counts_without_returning_private_fields(self) -> None:
        packet = build_packet(run_case("malformed-har"))
        self.assertEqual(packet["engineering"]["har_review"]["valid_entries"], 2)
        self.assertEqual(packet["engineering"]["har_review"]["malformed_entries"], 3)
        self.assertNotIn("fixture-auth-secret", json.dumps(packet))
        self.assertNotIn("fixture-query-secret", json.dumps(packet))

    def test_cli_runs_each_case_in_one_command(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "incident_kit"], check=True, capture_output=True, text=True, timeout=20
        )
        payload = json.loads(result.stdout)
        self.assertEqual(
            [packet["case"] for packet in payload],
            [
                "refresh-race", "rate-limit", "idempotency-conflict",
                "lost-order-response", "webhook-retry", "malformed-har",
            ],
        )
        self.assertFalse(result.stderr)

    def test_cli_imports_har_without_copying_request_headers(self) -> None:
        with TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.har"
            capture.write_text(json.dumps(run_case("malformed-har")["har"]), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "incident_kit", "--har", str(capture)],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(json.loads(result.stdout)[0]["engineering"]["har_review"]["valid_entries"], 2)
            self.assertNotIn("fixture-auth-secret", result.stdout)


if __name__ == "__main__":
    unittest.main()
