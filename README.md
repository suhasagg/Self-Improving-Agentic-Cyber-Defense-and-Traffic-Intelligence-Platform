# Self-Improving Agentic Cyber Defense and Traffic Intelligence Platform

A defensive, analyst-in-the-loop traffic review framework for traditional distributed systems and AI-agent applications. It turns **approved, redacted traffic aggregates** into explainable service summaries, review findings, contextual runbook guidance and feedback-driven documentation improvements.

This repository implements a bounded offline reference core. It is not a production-certified intrusion prevention system, a live traffic interceptor, an offensive toolkit, or an autonomous enforcement system. No component scans networks, executes traffic, changes access controls, calls external systems, or deploys policies. All usage must be limited to systems and data that the operator is authorized to monitor.

## Contents

- [Purpose and use cases](#purpose-and-use-cases)
- [What is implemented](#what-is-implemented)
- [System design](#system-design)
- [Module-by-module functionality](#module-by-module-functionality)
- [Data contracts](#data-contracts)
- [Run the framework](#run-the-framework)
- [Self-improvement and human review](#self-improvement-and-human-review)
- [Production architecture and deployment boundaries](#production-architecture-and-deployment-boundaries)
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
| Reporting | JSON and offline HTML | Tested |
| Container | Non-root, network-independent batch entrypoint | Dockerfile included; image not built locally |
| Kafka/Flink, vector database, live LLM, MCP gateway, enforcement | Architecture extension boundaries only | Not implemented |

## System design

### Logical architecture

```mermaid
flowchart TD
    A["Approved redacted aggregate exports"] --> B["Contract validation"]
    I["Approved pseudonymous service inventory"] --> B
    B --> C["Traffic summary stage"]
    C --> D["Review triage stage"]
    D --> E["Graph-context and runbook stage"]
    I --> E
    F["Analyst-reviewed findings"] --> G["Evaluation stage"]
    E --> G
    G --> H["Improvement proposal stage"]
    H --> J["Read-only JSON and HTML report"]
    J --> K["Authorized human analyst"]
    K --> F
```

The workflow is a directed acyclic graph; a run has no autonomous feedback loop. The feedback arrow describes the analyst's next offline run. No node can access a network, perform a system action, or modify an enforcement policy.

### Separation of planes

| Plane | Responsibility |
|---|---|
| Data input | Authorized exports of aggregate counters; source authentication belongs to upstream collectors. |
| Analytics | Validate and summarize bounded batches. |
| Knowledge | Retrieve context from approved dependency inventory and curated local runbooks. |
| Review | Categorize observations and incorporate analyst labels. |
| Improvement | Create non-executable documentation/test coverage proposals for human review. |
| Presentation | Render immutable-in-intent review artifacts. |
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

### 9. Output — `sentinel/report.py`

Creates deterministic JSON and an offline HTML dashboard, escaping displayed values and using a restrictive content security policy. Each output is written through an atomic replacement; the pair is not a transactional bundle. Use a fresh protected output directory for each run.

### 10. CLI — `sentinel/__main__.py`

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

## Validation and testing

```bash
python -m unittest discover -s tests -v
python -m compileall -q sentinel tests
```

Tests cover summary totals, ordering invariance, graph context, schema errors, counter bounds, duplicate windows and keys, unknown dependencies, feedback joins, HTML escaping, report persistence and the CLI. Optional LangGraph equivalence is skipped if the dependency is unavailable.

## Repository structure

```text
sentinel/
  __init__.py       Package metadata
  __main__.py       CLI
  contracts.py      Input contracts and bounded parser
  context.py        Approved graph inventory and runbooks
  workflow.py       Read-only analytics and evaluation stages
  report.py         JSON and HTML review output
tests/
  test_framework.py Regression and integration tests
examples/
  inventory.jsonl  Synthetic service inventory
  windows.jsonl    Synthetic aggregate traffic
  feedback.jsonl   Synthetic analyst reviews
docs/
  architecture.md  Deployment and assurance considerations
Dockerfile         Non-root reference batch container
pyproject.toml     Package metadata and optional LangGraph dependency
```

## Limitations

This is a working offline reference framework, not a fully production-ready security platform. It doesn't provide real-time analytics, live traffic interception, application/endpoint protection, an LLM integration, semantic GraphRAG, authentication for a hosted service, automated incident response, autonomous policy deployment, live Kafka/Flink integration, or production benchmarks. Accuracy requires independently labeled data; review metrics do not establish recall or attack detection effectiveness.

Treat the included code and conceptual architecture as a portfolio-quality starting point that requires security review, operational integration tests, dependency verification, and environment-specific validation before any organizational deployment.
