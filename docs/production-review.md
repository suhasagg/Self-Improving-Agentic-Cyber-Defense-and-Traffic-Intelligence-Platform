# Production-style architecture: verified defensive analytics worker

## 1. Purpose, boundary and non-goals

This release is a production-oriented reference for an offline security operations review worker. It accepts only previously aggregated, authorized traffic and alert exports and produces findings for human interpretation. It is not a complete real-time security platform. Real IDS sensors, raw traffic capture, live security enforcement, centralized identity, multi-tenant hosting and automated response are not part of the runtime.

The verified-job entrypoint is preferred for a controlled pilot. Its API is a local command, not an exposed HTTP endpoint. It preserves the previous offline workflow and adds authenticated source bundle intake and durable artifact publication.

## 2. System context

```mermaid
flowchart LR
    subgraph OWNED["Independently managed enterprise environment"]
        SENSOR["Existing IDS, API and endpoint products"]
        EXPORT["Authorized redacted aggregate exporter"]
        SENSOR --> EXPORT
    end
    subgraph REVIEW["Isolated review environment"]
        AUTH["Manifest authentication"]
        STAGE["Private bounded snapshot"]
        VALIDATE["Schema and scope validation"]
        WORKER["Fixed review stages"]
        ARCHIVE["Scoped SQLite archive"]
        REPORT["Verified report projection"]
        AUTH --> STAGE --> VALIDATE --> WORKER --> ARCHIVE --> REPORT
    end
    EXTERNAL["Approved secret management"] --> AUTH
    EXPORT --> AUTH
    REPORT --> ANALYST["Authorized analyst"]
    ANALYST --> CHANGE["Normal engineering change control"]
```

No reverse connection from the review worker to enterprise resources is provided. Analysts use established incident response tools outside this system.

## 3. Responsibilities by module

| Layer | Source module | Responsibilities |
|---|---|---|
| Export attestation | attestation.py | Shared-key HMAC manifest verification, fixed file set, byte bounds, regular-file reads, private staging |
| Intake | contracts.py, ids.py | Bounded JSONL parsing, exact keys, duplicate rejection, normalized counts and labels |
| Context | context.py | Approved inventory and local runbook retrieval |
| Analytics | workflow.py | Fixed deterministic summary, triage, context, evaluation and proposal sequence |
| Publication | job.py | Isolated snapshot processing, manifest identity in report, transactional archive then projection |
| Persistence | archive.py | Scope check, content-keyed idempotency, atomic SQLite bundle and unkeyed digest verification |
| Presentation | report.py | HTML with restrictive CSP and escaped fields, deterministic JSON |
| Improvement | workflow.py | Non-executable documentation/test proposals for human review |

## 4. Functional requirements and invariants

| Requirement | Enforced by this release? |
|---|---|
| Accept fixed-format pseudonymous aggregate files only | Yes, schema validation |
| Authenticate verified-job manifest and artifact bytes | Yes, HMAC and exact staged bytes |
| Enforce separate archive scope | Yes, logical mismatch check; host permissions required |
| Reject invalid or altered inputs before report publication | Yes, verified-job validation |
| Keep shared key out of generated artifacts | Yes, runtime never exports key material |
| Preserve idempotency of exact review replays | Yes, content-addressed artifact ID |
| Keep analysis read-only with respect to protected resources | Yes, no remote action clients |
| Authenticate human reviewer and telemetry producer separately | No, organizational responsibility |
| Validate export freshness and source truth | No, organizational responsibility |
| Provide multi-host availability or disaster recovery | No, operational integration required |
| Detect or prevent intrusions directly | No, existing validated security products |

## 5. Trust model

The exporter and verified worker share a secret established by an approved external key-management process. An HMAC protects the canonical manifest, which includes the format, algorithm, scope and artifact metadata. Each listed artifact is copied once into a private temporary directory and checked against the authenticated lengths and digests before parsing.

The runtime targets supported POSIX hosts with regular file checks and no-follow support for the final path component. Parent directories, the operating system and the local account are trusted. This is not an isolation mechanism for untrusted users on the same host. Symlink checks do not protect against a malicious administrator or compromised parent directory.

| Risk | Control in this worker | Residual risk |
|---|---|---|
| Accidental or unauthorized modification of an export | HMAC manifest and exact-byte verification | Shared-key holder can authenticate different data |
| Misrouted review input | Scope bound into manifest and archive | Logical scope is not tenant access control |
| Unlisted or raw fields | Fixed filenames and strict record schema | Pseudonymization quality belongs upstream |
| Partial input or report | Verified snapshot, SQLite transaction, verified export | Individual projection files are not an atomic directory |
| Duplicate publication | Deterministic report bundle identity | Distinct exports may overlap; durable source deduplication is external |
| Incorrect feedback | Batch-bound finding IDs and schema validation | Individual analyst identity and truth not verified |
| Record corruption | Stored sizes and unkeyed hashes | A malicious storage administrator can rewrite data and digests |
| Stale data | Explicit freshness-not-verified metadata | External time/sequence policy is required |

The shared key is never recorded in telemetry, logs, manifests, project files or reports. A shared-key MAC is not a public-key signature and does not provide individual attribution or non-repudiation. Source truth, source access authorization, independent freshness validation and output trust are separate concerns.

## 6. Sequence and transaction boundaries

1. Upstream authorized exporter prepares the fixed redacted aggregate files.
2. Exporter seals artifact metadata under the scoped shared key after completing the batch.
3. Worker verifies manifest shape and authentication tag.
4. Worker copies only authenticated declared artifacts and verifies each copy's length and digest.
5. The private staged files are processed by the strict inventory, traffic, IDS and feedback parsers.
6. Deterministic review stages construct the report; authenticated bundle identity is added.
7. SQLite inserts both artifacts and their archive manifest in one transaction. Exact duplicates are read back and compared.
8. After transaction commit, the worker verifies and exports the archived artifacts to a record-specific directory.
9. The operator receives the record identity. A projection failure can be recovered from the committed archive.

If authentication, staging or parsing fails, the job publishes no review. Temporary files are cleaned by normal context manager exit; operating-system crash cleanup must be handled by the deployment owner. Keys are passed by file path, not command-line values.

## 7. Deployment profile

Use a dedicated, non-root workload identity on a supported POSIX host with separate, protected local directories for source bundles, secret files, archives and report projections. The host must enforce filesystem ownership and access control. Provide no remote action interface. Limit CPU, memory, temporary disk and output disk under the organization's workload policy. Restrict network access and run the worker as a bounded batch process.

Use separate approved keys and archives for distinct authority scopes. Provision keys securely, rotate under change control, restrict identities able to read them and coordinate exporter/worker updates. This repository does not manage secrets or enforce rotation. Do not commit actual keys or telemetry. Verify dependencies and the deployment image before rollout.

The Dockerfile retains the original default demo entrypoint for compatibility. For an authorized verified job, provision a controlled container command that explicitly invokes `python -m sentinel.job` with mounted protected input, secret and storage locations. This image has not been built, scanned or independently certified in this workspace.

## 8. Performance and scaling

The verified job reads at most 32 MiB per declared artifact; at most four data artifacts are supported. Authentication and byte hashing are streaming, with temporary copies bounded by the manifest file set. Data parsing is bounded independently by record caps. The review aggregates a batch in memory and canonical sorting provides deterministic identities. Sizing must account for input JSON parsing overhead, report bytes, temporary files and SQLite transaction space. Measure the expected workload before deployment.

Scale by scheduling separate approved, isolated batches, not by sharing one SQLite database across remote hosts. Use independently managed exporters and storage to handle event-time completeness, durable source offsets and retention. The prototype does not claim a throughput, latency or availability SLO.

## 9. Quality assurance and release acceptance

The automated tests use synthetic aggregate data and ephemeral local credentials. They cover manifest determinism, strict validation, incorrect keys, changed artifacts, scope mismatches, private key file permissions, final-component symlink rejection, immutable snapshot semantics, invalid authenticated data, replay, archive verification and CLI execution. The built-in deterministic engine is covered by the default test suite.

A real deployment must also satisfy independent security review, dependency and image review, verified source integration, key lifecycle review, access auditing, performance characterization, failure injection, backup restoration, controlled operator training and legal/privacy review as applicable. An optional LangGraph engine is not used by the verified job; the latter deliberately chooses the tested built-in workflow.

## 10. Self-improvement governance

The improvement agent only proposes clarification of review documentation and tests. A human decides whether to accept a proposal. Changes follow normal peer review, versioning and regression validation. No change to tool privileges, resource access, enforcement policies, detection thresholds or response operations can be made by feedback.

## 11. Operational recovery

See [operations guide](operations.md). Nonzero exit is a review failure, not an attack verdict. A missing scope or incorrect key must be resolved through the approved export/key process. An archive mismatch requires an integrity investigation, not an attempt to overwrite the record. For a failed projection, locate the committed record and verify it before re-exporting it. Retain original approved input identity and associated archive record according to organizational policy.

## 12. Reference material

- NIST, [Message Authentication Codes](https://csrc.nist.gov/projects/message-authentication-codes).
- OWASP, [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

These references support the design's separation of authentication, integrity, data minimization and authorization. They do not certify this implementation.
