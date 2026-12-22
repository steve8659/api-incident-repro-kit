# Tier 2 · API Support Engineering

**API Incident Repro Kit** runs five B2B support cases and turns the evidence into a customer update and a redacted engineering handoff.
The demo reproduces a one-time refresh rotation, isolates a tenant-specific 429 burst, and proves retries can be handled without duplicate orders or webhook receipts.

[![API incident checks](https://github.com/steve8659/api-incident-repro-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/steve8659/api-incident-repro-kit/actions/workflows/ci.yml)

**Target roles** · Technical Support Engineer II · API Support Engineer · Integration Support Engineer

## Quickstart

Run from the repository root with Python 3.12.

```sh
python3 -m incident_kit
```

Inspect one escalation with `python3 -m incident_kit --case idempotency-conflict`. Save the full packet with `--output packets.json`. Run the behavior tests with `python3 -m unittest discover -s incident_kit -t . -v`.

To run with Docker, build with `docker build -t api-incident-lab .`, then run `docker run --rm --network none api-incident-lab`. The service binds to loopback on an ephemeral port. Four cases use real local HTTP and transactional SQLite. The HAR case reads a synthetic browser network capture.

Review the [sample engineering handoff](sample-escalation.json) or use `--har capture.har` to check metadata from a local capture. Keep the raw capture local and share only the reviewed output.

## Results

| Reproduction | Observed evidence | Support decision |
| --- | --- | --- |
| Two clients refresh the same generation | One 200 and one 400. SQL shows one committed rotation. | Correlate both requests. Have the client coordinate refresh and retain the winning credential. |
| Five requests arrive in one tenant’s quota window | Three 200s and two 429s with `Retry-After: 8`. A control tenant and the next window return 200. | Scope the issue to the tenant and window. Honor the retry interval. |
| Same idempotency key, same then changed order | 201 → 200 → 409. One order persisted for the affected tenant. | Treat the repeat as a replay. Escalate conflicting content with request IDs and row counts. |
| Webhook recipient is briefly unavailable | 503 → 204 → 200. One delivery receipt persisted after retry and duplicate. | Verify receipt before closing the incident. |
| HAR contains unusable entries and sensitive fields | Two of five entries produce safe metadata. Three are malformed. | Request a clean capture if the remaining evidence cannot support a conclusion. |

## Design decisions

```mermaid
flowchart LR
    A["Reproduction"] --> B["Local API and SQL"]
    B --> C["Correlated evidence"]
    C --> D["Customer update"]
    C --> E["Engineering packet"]
```

- Request IDs connect individual responses to structured events. The impact tally counts unique fixture requests and keeps the control tenant visible.
- The customer update explains impact and next steps. The internal packet gives exact reproduction steps, event chronology, and allowlisted SQL with observed rows.
- HAR handling keeps narrow metadata and excludes source URLs, bodies and credentials. The included fixtures contain synthetic values.

## Limitations

The lab models refresh rotation with fixture generation numbers, applies quotas with a controlled clock, and stores state in temporary SQLite. It exercises support diagnosis and API contracts on one host. A production identity provider, distributed quota system, and customer telemetry require separate integration evidence.

## What I’d do next

Extend the same contract checks to a PostgreSQL-backed staging service and compare rate-limit behavior across multiple API processes.

## Interview walkthrough

“I would show the two refresh requests that used the same generation. One succeeded and one failed. The database shows a single committed rotation, so I can tell Engineering exactly which requests to trace and help the customer coordinate refresh across workers. I use a separate control tenant to avoid calling an account-level problem a platform outage.”
