# Self-Improving Agentic Cyber Defense and Traffic Intelligence Platform

A defensive, analyst-in-the-loop traffic review framework for traditional distributed systems and AI-agent applications. It turns **approved, redacted traffic aggregates** into explainable service summaries, review findings, contextual runbook guidance and feedback-driven documentation improvements.

This repository implements a bounded offline reference core. It is not a production-certified intrusion prevention system, a live traffic interceptor, an offensive toolkit, or an autonomous enforcement system. No component scans networks, executes traffic, changes access controls, calls external systems, or deploys policies. All usage must be limited to systems and data that the operator is authorized to monitor.

## Release 0.3 — verified security review jobs

The new verified-job entrypoint authenticates local aggregate input bundles with a shared-key HMAC-SHA-256 manifest, copies exactly the authenticated bytes into a private temporary directory, validates the defensive inputs, runs the bounded review workflow and commits a complete report bundle to the local archive. It rejects mismatched scopes, malformed manifests, altered artifacts and missing files before publishing a review.

This adds a production-oriented trusted-data boundary to the existing offline reference implementation. It does not constitute an independently audited or complete production IDS. Upstream sensor validation, real-time detection and prevention, organization-wide access control, key lifecycle management, disaster recovery and live infrastructure integrations remain separately owned responsibilities.

For the complete verified-job design, deployment model and threat boundaries, see [Production review architecture](docs/production-review.md).

## Release 0.2 — intrusion-detection alert review

The platform now implements the **analyst-facing portion of an agentic intrusion detection system (IDS)**. It accepts redacted aggregate alerts from existing approved network, endpoint, identity, application and AI-agent security products, correlates them at service level, presents their reported classifications, and routes observations through the same controlled review and improvement workflow.

It also includes a transactional SQLite archive, artifact integrity verification, input provenance digests and telemetry quality metrics. The archive is scoped to one operator-approved pseudonymous domain per database. It does not collect raw packets, generate new intrusion-detection signatures, authenticate alert producers, independently detect attacks, or execute incident response actions.

This is a production-oriented **offline IDS review component**, not a complete real-time production IDS or intrusion prevention system. The architecture below makes explicit what is implemented and where established upstream controls and authorized analyst processes remain necessary.

## Contents

- [Purpose and use cases](#purpose-and-use-cases)
- [What is implemented](#what-is-implemented)
- [System design](#system-design)
- [Module-by-module functionality](#module-by-module-functionality)
- [Data contracts](#data-contracts)
- [Run the framework](#run-the-framework)
- [Self-improvement and human review](#self-improvement-and-human-review)
- [Production architecture and deployment boundaries](#production-architecture-and-deployment-boundaries)
- [IDS alert analysis](#ids-alert-analysis)
- [Durable archive and verification](#durable-archive-and-verification)
- [Verified production-style review job](#verified-production-style-review-job)
- [Production review architecture](docs/production-review.md)
- [Operations and deployment checklist](docs/operations.md)
- [Validation and testing](#validation-and-testing)
- [Limitations](#limitations)

## Purpose and use cases

Enterprise services already produce telemetry from application gateways, existing security products, workload identity systems and observability platforms. AI-agent applications introduce additional tool use and delegation events. Analysts need a consistent way to interpret these signals without exposing raw requests or confusing a service error with an attack.

Examples:

- API gateway: summarize existing access-control denials for a service owner's review.
- Microservices: summarize error totals and relate them to authorized dependency inventory.
- MCP/A2A applications: use redacted policy-decision counts from the existing security layer. The framework does not invoke MCP tools or connect to A2A peers.
- Reliability: identify telemetry loss that prevents confident conclusions.
- Security operations: preserve analyst feedback and identify review playbooks needing clarification.

These are review aids, not diagnoses or automatically enforced security decisions.

## What is implemented

| Component | Implementation | Status |
|---|---|---|
| Offline ingestion | Strict bounded UTF-8 JSONL contract | Tested |
| Traffic analytics | Per-service aggregate counters | Tested |
| Triage stage | Deterministic review categories | Tested |
| Graph context | Operator-supplied dependency inventory | Tested |
| Knowledge retrieval | Curated local runbooks | Tested |
| Multi-stage orchestration | Deterministic Python workflow | Tested |
| LangGraph adapter | Optional StateGraph with identical stages | Included, optional dependency untested locally |
| Evaluation | Human feedback, coverage and actionable review fraction | Tested |
| Improvement queue | Pending documentation and test coverage proposals | Tested |
| IDS alert review | Validated aggregate alerts, service grouping, source/label summaries | Tested |
| Telemetry quality | Observed service coverage, dropped telemetry and alert totals | Tested |
| Provenance context | Inventory/runbook SHA-256 digests and framework version | Tested |
| Transactional archive | Scoped SQLite archive, idempotent publication and verification | Tested |
| Input authentication | Shared-key HMAC-SHA-256 manifest, bounded artifacts, scope verification | Tested on local POSIX host |
| Verified job | Authenticate, stage, parse, review, archive, export | Tested with synthetic input |
| Output provenance | Authenticated input manifest identity recorded in the report | Tested |
| Reporting | JSON and offline HTML | Tested |
| Container | Non-root, network-independent batch entrypoint | Dockerfile included; image not built locally |
| Kafka/Flink, vector database, live LLM, MCP gateway, enforcement | Architecture extension boundaries only | Not implemented |

## System design

### Logical architecture

```mermaid
flowchart TD
    A["Approved redacted aggregate exports"] --> B["Contract validation"]
    I["Approved pseudonymous service inventory"] --> B
    IDS["Approved existing IDS aggregate alerts"] --> AUTH["Verified-job manifest and snapshot"]
    AUTH --> B
    B --> C["Traffic summary stage"]
    C --> D["Review triage stage"]
    D --> E["Graph-context and runbook stage"]
    I --> E
    F["Analyst-reviewed findings"] --> G["Evaluation stage"]
    E --> G
    G --> H["Improvement proposal stage"]
    H --> J["Read-only JSON and HTML report"]
    J --> ARC["Optional local transactional archive"]
    ARC --> VERIFY["Integrity verification / export"]
    J --> K["Authorized human analyst"]
    K --> F
```

The workflow is a directed acyclic graph; a run has no autonomous feedback loop. The feedback arrow describes the analyst's next offline run. No node can access a network, perform a system action, or modify an enforcement policy.

### Separation of planes

| Plane | Responsibility |
|---|---|
| Data input | Authorized aggregate exports; verified job authenticates a shared-key manifest. Sensor identity and export authorization remain upstream. |
| Analytics | Validate and summarize bounded batches. |
| Knowledge | Retrieve context from approved dependency inventory and curated local runbooks. |
| Review | Categorize observations and incorporate analyst labels. |
| Improvement | Create non-executable documentation/test coverage proposals for human review. |
| Presentation | Render review artifacts and optionally store an atomic archive bundle. |
| Enforcement | External trusted access-control and security products; outside this implementation. |

### Example flow

1. Existing enterprise controls record an access denial; the framework does not inspect or recreate the denied request.
2. The operator exports a minute-level aggregate for the service under a pseudonymous identifier.
3. Validation checks schema, count bounds, canonical timestamps, inventory membership and duplicate windows.
4. The summary stage combines totals by service. Triage creates a review finding for an observed denial, service error or telemetry drop.
5. The local context stage adds declared dependency count and a relevant curated runbook.
6. An analyst examines existing enterprise dashboards using their normal access controls, and labels the finding actionable, benign or uncertain.
7. The evaluation stage reports review coverage and actionable review fraction. Benign or uncertain labels may produce a documentation/test review proposal.
8. The analyst receives a local report. No resource is contacted or changed.

### Trust boundaries

- Inputs originate from an authenticated, authorized export process outside this codebase. File validity is not proof of source authenticity.
- Raw network packets, URLs, API tokens, user IDs, full prompts, tool arguments and request/response contents are not accepted.
- Service pseudonyms are not anonymity guarantees; use an approved upstream pseudonymization and access-control process.
- Source files and generated reports must remain in operator-controlled directories. The CLI is designed for an authorized operator on a trusted host; it is not exposed as a multi-tenant service.
- Findings are observations, not security verdicts. Existing security systems remain the authority.
- No executing agents, network discovery, automatic policy updates, credential handling, or action connectors are provided.
- Human feedback is treated as data. It cannot change the workflow or initiate external actions.

## Module-by-module functionality

### 1. Schema validation — `sentinel/contracts.py`

Strict parsing rejects unknown fields, duplicate keys, malformed timestamps, out-of-range counts, and invalid pseudonymous identifiers. Limits on record size and row count constrain memory and processing exposure. Counter invariants distinguish denied/error subsets from independent dropped telemetry.

### 2. Dependency context — `sentinel/context.py`

Loads a manually approved local graph: vertices are pseudonymous services and edges are declared dependencies. Unknown dependencies, duplicates and self-dependencies are rejected. The review report includes only the declared direct dependency count, not infrastructure addresses or discovered topology.

Runbook retrieval uses a controlled dictionary keyed by review category. The implementation is a deterministic precursor to GraphRAG, not semantic GraphRAG or an LLM. It deliberately avoids executing instructions embedded in data.

### 3. Traffic analysis — `sentinel/workflow.py:summarize`

Sum request, denied, error and dropped counts per service. Input order does not affect output. A canonical SHA-256 digest binds each finding to the input batch. Digesting is for identity, not authentication.

### 4. Review triage — `sentinel/workflow.py:triage`

Creates bounded review findings grounded in already observed aggregate signals. A finding is not a prediction or assertion of a cyberattack. Findings are not severity-ranked or converted into action commands.

### 5. Context agent — `sentinel/workflow.py:enrich`

Attaches the local inventory context and fixed runbook for a category. The stage reads only in-memory validated data.

### 6. Evaluation agent — `sentinel/workflow.py:evaluate`

Joins one analyst outcome to each eligible current finding ID. Unknown and duplicate feedback is rejected. Reports review coverage and actionable fraction; uncertain cases are kept separate.

### 7. Improvement agent — `sentinel/workflow.py:propose`

Benign/uncertain reviews create documentation and regression-test review suggestions. Each suggestion is explicitly pending. No policy weakening, model retraining, source rewriting, deployment or external action happens.

### 8. Orchestration — `sentinel/workflow.py:run`

The default engine uses a fixed serial stage sequence. The optional LangGraph engine constructs the same StateGraph with START/END and no tools or conditional execution loops. Neither engine uses an LLM.

### 9. IDS review adapter — `sentinel/ids.py`

Reads bounded, normalized alert aggregates from approved existing sensors. Source kind, category and upstream severity use closed enumerations. Input is deduplicated by record ID and service-minute/source/category/severity combination. Unknown services and raw fields are rejected. Service-level aggregation preserves observed counts and distinct source kinds without inferring a specific intrusion or attack path. The triage stage creates one additional IDS review finding for each service reporting alerts, with fixed review guidance.

### 10. Telemetry quality and provenance — `sentinel/workflow.py:summarize`

Reports inventory service count, number observed in traffic aggregates, observed-service fraction, input windows, reported dropped telemetry, IDS aggregate rows and reported IDS alert count. Inventory coverage is descriptive, not an availability SLO: a service may legitimately have no traffic. Canonical inventory and runbook SHA-256 hashes identify the context used with the framework version; they do not authenticate the source. Combined batches bind finding IDs to canonical traffic and IDS inputs. Traffic-only IDs are retained for compatibility.

### 11. Transactional archive — `sentinel/archive.py`

Stores the report JSON, escaped HTML and a content manifest as one SQLite transaction. A single-scope database rejects mismatched scopes and unknown database schemas. A content-derived record ID provides idempotency for exact report retries. A bounded read-only archive command verifies the stored manifest, scope and both artifact hashes before export. The archive has no deletion or remote API.

### 12. Output — `sentinel/report.py`

Creates deterministic JSON and an offline HTML dashboard, escaping displayed values and using a restrictive content security policy. Each ordinary output is written through an atomic replacement; the optional SQLite archive is the atomic bundle. Exports are projections of that verified bundle. Use a fresh protected output directory for each run.

### 13. CLI — `sentinel/__main__.py`

Local batch-run interface with explicit input, inventory, optional feedback and output paths. A validation or file error exits nonzero. There is no inbound HTTP server, packet interception, external client or active response API.

## Data contracts

Each input is a JSON Lines file; one object per line. No extra fields are permitted.

### Window record

| Field | Type | Description |
|---|---|---|
| window_id | Pseudonymous string | Unique per batch |
| minute | UTC timestamp | Canonical YYYY-MM-DDTHH:MM:00Z |
| service | Pseudonymous string | Must exist in inventory |
| requests | Integer | Observed aggregate count |
| denied | Integer | Existing policy-denied count |
| errors | Integer | Service error count, disjoint from denied |
| dropped | Integer | Independently recorded telemetry loss |

Constraints: counters are nonnegative bounded integers, denied + errors cannot exceed requests, and service-minute combinations must be unique. No raw traffic fields are supported.

### Inventory record

`service`: approved service pseudonym. `depends_on`: approved dependency pseudonyms. Each dependency must have an inventory record.

### Feedback record

`finding_id`: exact identifier from this batch's report. `outcome`: actionable, benign, or uncertain. IDs are derived from the canonical window batch and review category/service; they are not authentication tokens. Feedback must be stored with the source batch and obtained from an authorized analyst.

## Run the framework

Python 3.11 or newer. The default engine requires only the standard library.

```bash
python -m sentinel --inventory examples/inventory.jsonl --events examples/windows.jsonl --out reports
```

Open `reports/report.html` locally or inspect `reports/report.json`. Examples are entirely synthetic.

Review examples:

```bash
python -m sentinel --inventory examples/inventory.jsonl --events examples/windows.jsonl --feedback examples/feedback.jsonl --out reports-reviewed
```

The example generates four review findings from 75 aggregate observed requests across three pseudonymous services. The provided synthetic feedback covers three findings and yields two pending documentation review suggestions. These are not attack-detection benchmark results.

Optional LangGraph:

```bash
python -m pip install '.[graph]'
python -m sentinel --engine langgraph --inventory examples/inventory.jsonl --events examples/windows.jsonl --out reports-graph
```

The optional integration is not part of the dependency-free tested runtime; pin and verify dependencies before use.

## IDS alert analysis

### Source contract

The optional `--ids-alerts` JSONL input contains only aggregate alert records produced by already-authorized security products. It accepts no raw protocol content, IP addresses, arbitrary text, signatures or credentials.

| Field | Type | Meaning |
|---|---|---|
| alert_id | Pseudonymous identifier | Unique per batch |
| minute | UTC minute | Canonical UTC timestamp |
| service | Pseudonymous identifier | A service in the approved inventory |
| source_kind | Closed enum | network, endpoint, identity, application, agent |
| category | Closed enum | access, integrity, availability, policy, other |
| severity | Closed enum | informational, low, medium, high, critical, unknown |
| alerts | Positive bounded integer | Count of alerts already reported by the source |

Alert counts are not counts of unique attacks. Severity is recorded as supplied by the upstream system, not calculated by this code. Overlapping source observations may describe the same incident. Data gaps and repeated exports require independent handling by the export process. Service-level grouping does not claim cross-sensor causation or time-synchronized incident reconstruction.

### Example demo

```bash
python -m sentinel --inventory examples/inventory.jsonl --events examples/windows.jsonl --ids-alerts examples/ids-alerts.jsonl --out reports/ids
```

The synthetic fixture contributes three alert aggregate rows and four reported alerts across two services. It creates two additional review findings. It contains no real intrusion payloads and does not generate network traffic.

### Agentic IDS design

```mermaid
flowchart LR
    A["Existing approved security products"] --> B["Authorized aggregate exporter"]
    B --> C["Local IDS contract"]
    D["Approved traffic aggregate"] --> E["Traffic summary"]
    C --> F["IDS review adapter"]
    E --> G["Deterministic triage"]
    F --> G
    I["Approved inventory and local runbooks"] --> H["Context retrieval"]
    G --> H
    H --> J["Analyst review and evaluation"]
    J --> K["Documentation improvement queue"]
    K --> L["Report and archive"]
    L --> M["Human-controlled change review"]
```

| Layer | Implementation | Outside runtime |
|---|---|---|
| Network IDS | Approved alerts with network source kind | Sensor, signature engine and live packet processing |
| Endpoint IDS | Approved alerts with endpoint source kind | Endpoint agent and host inspection |
| Identity detection | Approved alerts with identity source kind | Authentication and prevention controls |
| Application IDS | Approved alerts with application source kind | Application firewall and runtime instrumentation |
| AI-agent IDS | Approved alerts with agent source kind | Live MCP/A2A, prompt/tool inspection or enforcement |
| Fusion | Service-level counts and source classifications | Full incident correlation and source authentication |
| Analyst workflow | Fixed triage, context, feedback and proposals | Human incident command and response |
| Durable review | Local integrity-checked SQLite archive | Central auditing, backups, protected retention |

The platform consumes security signals; it does not independently guarantee detection or prevention. Existing controls remain responsible for real-time protection.

## Durable archive and verification

Run the IDS review and persist an atomic bundle:

```bash
mkdir -p reports
python -m sentinel --inventory examples/inventory.jsonl --events examples/windows.jsonl --ids-alerts examples/ids-alerts.jsonl --archive reports/reviews.sqlite3 --archive-scope demo --out reports/ids
python -m sentinel.archive --database reports/reviews.sqlite3 --scope demo list
```

Use the actual record ID printed by the listing for local verification/export:

```bash
python -m sentinel.archive --database reports/reviews.sqlite3 --scope demo verify RECORD_ID
python -m sentinel.archive --database reports/reviews.sqlite3 --scope demo export RECORD_ID --out reports/export
```

The manifest includes archive schema, approved scope, batch ID, report schema, artifact sizes and SHA-256 values. The canonical manifest's SHA-256 is the record identity. The rendered JSON/HTML are stored transactionally and a replay of the same contents inserts no duplicate. A changed report, including new feedback, creates a distinct record. This is not a signed ledger or an audit system resistant to an administrator who can replace the database.

Read operations use SQLite's read-only mode. New archive files are initially created with owner-only permissions on supported hosts; an existing database must have independently verified filesystem access controls, ownership and backup policies. The parent directory must be operator-controlled. The scope field prevents accidental reuse across approved domains but is not a security isolation boundary. Use separate protected directories and databases for different authorities.

See [the operations guide](docs/operations.md) for readiness gates, archive recovery and operational responsibility.

## Verified production-style review job

The legacy `python -m sentinel` entrypoint remains available for local experimentation with approved aggregate data. It does not authenticate its inputs. The more restrictive `python -m sentinel.job` entrypoint is intended for a controlled offline review deployment.

### Data path and state transitions

```mermaid
flowchart TD
    A["Approved aggregate export directory"] --> B["Shared-key manifest authentication"]
    K["Operator-provisioned protected key"] --> B
    B --> C["Verify fixed artifact names, lengths and digests"]
    C --> D["Private authenticated snapshot"]
    D --> E["Strict schemas and inventory membership"]
    E --> F["Traffic and IDS summaries"]
    F --> G["Context, review, evaluation and improvement proposals"]
    G --> H["Transactional archive"]
    H --> I["Verify stored report bundle"]
    I --> J["Export to content-addressed report directory"]
    B -. rejection .-> X["No review publication"]
    C -. rejection .-> X
    E -. rejection .-> X
```

A failure before archive publication produces no new report. If a projection fails after commit, the archive is the authoritative copy; an identical rerun is idempotent. The pipeline does not perform security actions against any service.

### Authenticated export contract

An export bundle is a protected directory with the following fixed names:

| Required | File | Meaning |
|---|---|---|
| Yes | inventory.jsonl | Approved pseudonymous inventory |
| Yes | windows.jsonl | Redacted aggregate traffic |
| Optional | ids-alerts.jsonl | Redacted upstream alert counts |
| Optional | feedback.jsonl | Reviewed finding labels |
| Yes | manifest.json | Authenticated artifact metadata |

The manifest binds its format, algorithm, scope, exact file names, byte lengths and SHA-256 digests. A shared-key HMAC authenticates its canonical representation. Files not declared in the manifest are ignored. The parser independently validates the content of successfully authenticated files.

A protected 32-byte random secret must be provisioned by the organization's approved key-management process and separately provided to the authorized exporter and review worker. The repository does not ship credentials. Do not put the key in the export bundle, archive, logs, source control or public examples. Supported verified-job deployments use owner-private regular key files on POSIX filesystems.

### Executing a verified review

With an approved bundle directory and an already provisioned protected key, the authorized export process seals the fixed aggregate files:

```bash
python -m sentinel.attestation --bundle /approved/exports/demo --scope demo --key-file /protected/review.key seal --include-ids
```

Include `--include-feedback` only when the approved feedback file belongs to the same batch. The review worker verifies the bundle and archives the result:

```bash
python -m sentinel.job --bundle /approved/exports/demo --scope demo --key-file /protected/review.key --archive /protected/archive/reviews.sqlite3 --out /protected/reports
```

The command prints a successful record ID only after the archive and projection succeed. The report's input-attestation section identifies the manifest and scope. No secret is stored in the report.

### Functions and security invariants

- `sentinel.attestation.seal`: generate a bounded local artifact manifest for the approved export.
- `sentinel.attestation.stage_verified`: authenticate the manifest and verify each fixed file while taking a private snapshot; parse only copies that matched.
- `sentinel.job.execute`: run the fixed deterministic analytics stages against that snapshot, preserve manifest identity, publish through the archive and export the verified result.
- `sentinel.archive`: authoritative content-addressed persistence and read-only digest verification.
- No raw traffic fields, tool calls, live intrusion sensors or automated containment operations are accepted or executed.

HMAC demonstrates knowledge of a shared secret and protects the authenticated bytes from unnoticed changes by parties without the key. It is not a digital signature, proof of the upstream alert's truth, authorization of a human analyst or freshness check. The archive itself still uses unkeyed integrity digests; the manifest ID in a report is a reference to the verified input, not cryptographic authentication of the output. Establish key rotation, independently managed access controls, external audit and retention before organizational use.

See [production review design](docs/production-review.md) for trust boundaries, deployment prerequisites, failure handling and acceptance gates.

## Self-improvement and human review

The improvement process is deliberately separated from enforcement:

1. Collect review outcomes from authorized analysts.
2. Match outcomes to the exact aggregate batch.
3. Report review coverage and actionable review fraction.
4. Queue proposals to clarify runbooks and add regression coverage.
5. A human reviews the proposal under normal change control.
6. A maintainer makes and validates any accepted change using the repository's tests.

The system does not claim recursive model learning or automatic detection improvements. It supports a controlled feedback cycle. Analyst feedback alone must never alter permissions.

## Production architecture and deployment boundaries

This section is a proposed extension, not a claim of implemented infrastructure.

| Domain | Potential production technology | Required operational design |
|---|---|---|
| Export pipeline | Existing collectors, Kafka | Authenticated collectors, scoped topics, data minimization, retention controls |
| Aggregate processing | Flink or equivalent | Approved aggregation, deduplication, event-time semantics, consumer backpressure |
| Analytics worker | Current batch pipeline | Bounded batches, workload identity, immutable configs, resource limits |
| Analytical storage | ClickHouse | Tenant isolation, encryption, access control, deletion policy |
| Knowledge storage | Approved graph store | Inventory provenance, authorization, versioned snapshots |
| Orchestration | Optional LangGraph | Fixed read-only stages, predictable resource budgets |
| Presentation | Protected report host | Authentication, access auditing, no public sharing |
| Existing security controls | Enterprise gateways, SIEM, EDR | Independently managed; actions require authorized operational process |

### Reliability and scaling

- Partition approved aggregates by tenant and time outside this reference implementation. Never merge tenant scopes without explicit authorization.
- A production exporter should checkpoint offsets and define late-data semantics. Replayed windows need a persistent deduplication strategy at ingestion.
- This implementation loads one bounded batch in memory and computes aggregates in one pass followed by canonical sorting for digesting. Summary computation is O(n); canonical sorting is O(n log n); graph loading is O(vertices + edges). The report is O(services + findings).
- Use separate output paths and an externally managed publication mechanism for complete multi-file snapshots.
- Define service-level objectives from measured workloads; no throughput or latency claims are made here.
- Production monitoring should include batch age, rejected records, missing telemetry, batch duration, review coverage, storage failure and resource utilization.
- Keep raw traffic collection and retention out of the analytics worker. Retention, legal approval, tenant access and disaster recovery must be configured and tested independently.

### Container usage

A Dockerfile is supplied for a non-root local batch job. Mount input read-only, give the runtime user an approved writable output location, and use a network-disabled execution environment. Verify the image and pin the base image digest in deployment infrastructure; the image has not been built in this workspace.

### Security guidance

Use existing independently managed security controls. Do not substitute the report's review status for an authorization decision. Ensure collection and logging are authorized, minimize retained information and validate inputs.

References for design review:

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [NIST Message Authentication Codes](https://csrc.nist.gov/projects/message-authentication-codes)

## Validation and testing

```bash
python -m unittest discover -s tests -v
python -m compileall -q sentinel tests
```

Tests cover summary totals, ordering invariance, graph context, schema errors, counter bounds, duplicate windows and keys, unknown dependencies, feedback joins, IDS alert normalization, archive integrity, duplicate/concurrent replay, database scope mismatch, export, HTML escaping and both CLIs. Optional LangGraph equivalence is skipped if the dependency is unavailable. Verified-job regressions additionally cover altered manifests and artifacts, wrong keys and scopes, malformed authenticated telemetry, symlink rejection, private key file permissions, exact snapshot use and idempotent replay. No live system was monitored.

## Repository structure

```text
sentinel/
  __init__.py       Package metadata
  __main__.py       CLI
  contracts.py      Input contracts and bounded parser
  context.py        Approved graph inventory and runbooks
  ids.py            Upstream IDS aggregate normalization
  archive.py        Transactional scoped artifact archive
  attestation.py    Authenticated local input manifests
  job.py            Verified batch job and artifact publication
  workflow.py       Read-only analytics and evaluation stages
  report.py         JSON and HTML review output
tests/
  test_framework.py Regression and integration tests
  test_ids_archive.py IDS and archive tests
  test_verified_job.py Authenticated snapshot and job regressions
examples/
  inventory.jsonl  Synthetic service inventory
  windows.jsonl    Synthetic aggregate traffic
  feedback.jsonl   Synthetic analyst reviews
  ids-alerts.jsonl  Synthetic upstream alert aggregates
docs/
  architecture.md  Deployment and assurance considerations
  operations.md    Operational readiness checklist
  production-review.md  Production-style trust model, architecture and operating procedures
Dockerfile         Non-root reference batch container
pyproject.toml     Package metadata and optional LangGraph dependency
```

## Limitations

This is a working offline reference framework, not a fully production-ready security platform. It does not provide a live IDS sensor, signature-based intrusion detection, real-time prevention, live traffic interception, application/endpoint protection, an LLM integration, semantic GraphRAG, authentication for a hosted service, automated incident response, autonomous policy deployment, live Kafka/Flink integration, or production benchmarks. Accuracy requires independently labeled data; review metrics do not establish recall or attack detection effectiveness.

Treat the included code and conceptual architecture as a portfolio-quality starting point that requires security review, operational integration tests, dependency verification, and environment-specific validation before any organizational deployment.
