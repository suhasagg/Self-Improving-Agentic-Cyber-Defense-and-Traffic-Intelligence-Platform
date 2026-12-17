# Operational readiness and analyst workflow

## Status and deployment scope

The tested runtime is a local, read-only security review worker with a local transactional artifact archive and optional authenticated-input job. For a controlled deployment, use the verified-job entrypoint described in [production review architecture](production-review.md). It is not a hosted SIEM, live IDS collector or IPS. This guide sets acceptance requirements for a controlled deployment; it does not assert those requirements have been fulfilled.

## Ownership and responsibility

| Function | Responsible party |
|---|---|
| Source authentication and telemetry export | Existing security-product and observability owners |
| Authorization, privacy and retention | Organization data/security owner |
| Approved service inventory | Service owners |
| Review runtime and change control | Platform maintainer |
| Analyst feedback and incident classification | Authorized security operations analyst |
| Existing security countermeasures | Authorized infrastructure/security teams |
| Backup and recovery validation | Storage/operations owner |

## Deployment checklist

- Provision a dedicated shared key through an approved process; keep it separate from input and archive storage. Verify private file ownership and permissions.
- Define authenticated export ownership, key rotation, scope mapping and freshness requirements. The runtime verifies bytes but does not establish export recency.

- Approve export purpose, data minimization, retention and scope.
- Verify that upstream collectors preserve lawful logging provenance.
- Use an isolated non-root execution environment without external network access.
- Provision separate protected input, report and archive directories for each authorized scope. Verify ownership and permissions.
- Pin and review dependency and base-image versions, run dependency checks and organization-required software review.
- Validate known-good synthetic inputs, expected reports and malformed-record rejection.
- Verify archive scope mismatch rejection, idempotent replay, artifact integrity verification, and recovery from backup.
- Load-test the expected batch size in the actual environment; define latency, throughput and resource budgets from measurements.
- Agree on analyst review cadence, escalation and incident process. A review status is not permission to take action.
- Confirm independent access-control enforcement and incident response remain operational if this reference worker is unavailable.

## Run lifecycle

1. An approved upstream system produces a redacted aggregate export.
2. An authorized operator places it in a protected read-only input location.
3. The worker validates the batch, computes deterministic summaries and prepares a review artifact.
4. The optional archive writes JSON, HTML and a manifest within one SQLite transaction. The full artifact identity is returned only after commit.
5. Local projection files are written separately. If a projection write fails after the archive has committed, the command returns an error; rerun with the identical input or export the verified archive record.
6. The analyst inspects findings through the existing approved incident process and supplies a reviewed feedback file for the exact original batch.
7. New feedback creates a new archive artifact; the original remains available.

## Storage semantics and recovery

Use an isolated, supported local filesystem. SQLite writes use an immediate transaction and full synchronous setting. A content-keyed replay returns the existing record only after checking its bytes. Read operations use a read-only connection, and artifact export verifies sizes, digests and scope before writing.

The archive is not designed for concurrent multi-host writers or a remote shared network filesystem. It has no centralized access control, retention automation or backup scheduler. Use a separate archive per approved scope and enforce access through the host. Do not expose the database directly to clients.

Schedule approved backups during a quiescent period or using an organization-approved SQLite-consistent backup process. Test restoration into a separate protected location. Verify a representative set of archive records, then validate the upstream provenance separately. No unkeyed digest can establish the authority of an alert producer or prevent malicious rewriting by an archive administrator.

## Metrics and operational indicators

| Indicator | Interpretation |
|---|---|
| Input windows | Number of accepted aggregate windows |
| Observed service fraction | Services with traffic windows divided by approved inventory; not a completeness guarantee |
| Reported dropped telemetry | Loss count supplied by the exporter; investigate before interpreting findings |
| Reported IDS alerts | Sum of upstream alert counts; not distinct confirmed intrusions |
| Review coverage | Total human-reviewed findings divided by findings |
| Actionable review fraction | Actionable divided by actionable plus benign reviewed cases; not precision or recall for all attacks |
| Archive failures | Track nonzero command exit status and local storage health |
| Duplicate archive replay | Expected for exact reruns; one content identity per artifact |

Track processing duration and disk use externally. Set retention and access requirements before storing operational data. No automated response, policy change or network action is initiated by these indicators.

## Failure handling

| Failure | Required response |
|---|---|
| Unexpected field, duplicate or invalid classification | Reject batch, correct export through authorized process |
| Unknown service | Verify the approved inventory and data ownership |
| Missing or incomplete telemetry | Treat conclusions as limited; review exporter health |
| Archive scope mismatch | Stop and confirm the correct archive/scope |
| Artifact digest mismatch | Do not trust/export that record; investigate integrity through the approved process |
| Report projection failure | Check the archive commit status; export verified contents or replay the batch |
| Optional orchestration dependency unavailable | Use the tested built-in engine |
| Worker unavailable | Continue using the independently managed enterprise security controls |

## Evolution gate

The reference implementation proposes documentation and test review only. An authorized maintainer decides the next action. Use reviewed test datasets, versioned changes, peer review and rollback planning. Avoid treating analyst feedback as sufficient evidence to modify detection or authorization controls.

## Security model and limitations

The local host is trusted to enforce access. The app does not provide authentication for a hosted service; the scope check is a guard against accidental mixing, not an authorization boundary. File paths are supplied by an authorized operator. A malicious local administrator can replace the runtime, input, database and manifest; external signatures and access logging belong in independently reviewed infrastructure.

The reference runtime is not a substitute for an established network or endpoint IDS or production security gateway. Integration of security products should use approved vendor export functions and organization-specific procedures. No active interception, network discovery or incident action integration is included.
