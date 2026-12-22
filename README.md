# API Incident Repro Kit

The lab runs six B2B support cases and turns the evidence into a customer update and a redacted engineering handoff.
It reproduces a refresh race, a tenant-specific 429 burst, a lost order response after commit, and a webhook retry.

[![API incident checks](https://github.com/steve8659/api-incident-repro-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/steve8659/api-incident-repro-kit/actions/workflows/ci.yml)

**Target roles** · Technical Support Engineer II · API Support Engineer · Integration Support Engineer

Reviewer feedback helped identify the customer-scope and HAR evidence gaps.

## Quickstart

Run from the repository root with Python 3.12.

```sh
python3 -m incident_kit
```

Inspect a lost response with `python3 -m incident_kit --case lost-order-response`. Save the full packet with `--output packets.json`. Run the behavior tests with `python3 -m unittest discover -s incident_kit -t . -v`.

To run with Docker, build with `docker build -t api-incident-lab .`, then run `docker run --rm --network none api-incident-lab`. The service binds to loopback on an ephemeral port. Five cases use real local HTTP and transactional SQLite. The HAR case reads a synthetic browser network capture.

Review the [sample engineering handoff](sample-escalation.json) or run `python3 -m incident_kit --har capture.har --output escalation.json` to diagnose a local Chrome, Firefox, or other HAR export up to 64 MiB. Counts cover the entire capture, including failures after the first 1,000 entries. The engineering packet keeps at most 1,000 request rows and prioritizes failed responses. Keep the raw capture local and share only the reviewed output.

Each detail row identifies the source entry number, an endpoint label grouped by origin and path, and the request start time in UTC when the capture supplied one. To look up the original request ID privately for entry 18, run `python3 -m incident_kit --har capture.har --request-id 18`. Shareable packets carry aliases.

## Results

| Reproduction | Observed evidence | Support decision |
| --- | --- | --- |
| Two clients refresh the same generation | One 200 and one 400. SQL shows one committed rotation. | Correlate both requests. Have the client coordinate refresh and retain the winning credential. |
| Five requests arrive in one tenant’s quota window | Three 200s and two 429s with `Retry-After: 8`. A control tenant and the next window return 200. | Scope the issue to the tenant and window. Honor the retry interval. |
| Same idempotency key, same then changed order | 201 → 200 → 409. One order persisted for the affected tenant. | Treat the repeat as a replay. Escalate conflicting content with request IDs and row counts. |
| Order commits before its response is lost | The client receives no response. Reusing the original key leaves one row. In the control, a fresh key creates a second order. | Confirm whether the first write committed. Retry the same intent with the original key. |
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
- HAR handling keeps bounded status, timing, method, and known route metadata. It replaces other paths and source request identifiers with safe labels. Customer packets exclude source URLs, bodies, and credentials.
- HAR customer updates list the observed status codes and counts. Rate limits get retry guidance, and 5xx responses and requests without a response get a server-log correlation step. A browser capture establishes what its requests received. Wider impact and root cause require server evidence.

## Limitations

The lab models refresh rotation with fixture generation numbers, applies quotas with a controlled clock, and stores state in temporary SQLite. It exercises support diagnosis and API contracts on one host. A production identity provider, distributed quota system, and customer telemetry require separate integration evidence.

## What I’d do next

Extend the same contract checks to a PostgreSQL-backed staging service and compare rate-limit behavior across multiple API processes.

## Interview walkthrough

“I would show the two refresh requests that used the same generation. One succeeded and one failed. The database shows a single committed rotation, so I can tell Engineering exactly which requests to trace and help the customer coordinate refresh across workers. I use a separate control tenant to avoid calling an account-level problem a platform outage.”
