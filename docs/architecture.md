# Architecture and assurance notes

## Design decisions

- The upstream enterprise security stack is the source of control decisions. The framework receives exported aggregate records, not raw requests.
- One operator invocation produces one bounded report. A fixed stage graph avoids unpredictable actions and unbounded agent loops.
- Reference runbooks are curated and local. No imported document is treated as a system instruction.
- Analyst feedback is batch-bound and cannot change configuration or execute commands.
- Inventory pseudonyms and direct dependency counts provide context without infrastructure discovery.
- The HTML report has no scripts or network references.

## Functional assurance matrix

| Requirement | Verification |
|---|---|
| Reproducibility | Same records in different order produce the same findings and report. |
| Data minimization | Unknown fields and malformed identifiers are rejected. |
| Data quality | Counter invariants, record limits and duplicate checks. |
| Review traceability | Report has batch digest and stable findings. |
| Feedback validation | Unknown/duplicate findings fail; review coverage is explicit. |
| No autonomous action | No action tools, network clients, system policy writers or command runners in runtime. |
| Presentation safety | HTML escaping, CSP, atomic per-file output. |
| IDS review | Strict aggregate alert schema from approved sources; no independent detection claim. |
| Transactional persistence | Single-scope SQLite publication, idempotent replay, verified export. |
| Input origin authentication | Verified-job HMAC with operator-provisioned key, authenticated scope and byte snapshot; no hardware-backed or individual identity guarantee. |
| Availability | Bounded rows/line size; controlled error exits on invalid inputs. |

## Known operational gaps

The local batch process has no hosted authentication, authorization, streaming ingestion, tenant boundary, durable ingestion deduplication, distributed state store, signed provenance, remote agent communication or high availability. Host filesystem permissions are the access boundary. Atomic file replacement prevents partial reads of a single report but not partial multi-file publication. The optional SQLite archive is the transactional authoritative artifact bundle. The report digest is unkeyed and is not a signature.

Before using organization telemetry, a responsible owner must approve data handling, validate source provenance, define retention requirements, provision an isolated least-privilege runtime and establish an incident handling process. Review the outputs manually during a controlled pilot. Do not connect the reference runtime to a system action interface.

## Evaluation interpretation

The demo has synthetic review outcomes. Review coverage = reviewed / total findings, when findings exist. Actionable review fraction = actionable / (actionable + benign), when resolved reviews exist. Neither metric estimates recall. The system cannot infer whether an unreviewed or unobserved event was malicious. Treat uncertain and missing labels distinctly.

## Change management

Keep reviewed inputs, generated batch digest and approved runbook version with the analyst's review record. Treat a new runbook or code revision as a normal software change: peer review, unit tests, controlled deployment and rollback. No change to resource permissions belongs in this project's improvement queue.
