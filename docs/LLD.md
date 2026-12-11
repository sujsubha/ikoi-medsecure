# Low-Level Design (LLD)

**Baseline:** v0.2

## 1. Application structure

### Spring Boot backend (packages)

``` text
com.medsecure
  common/          errors (problem details), paging, time, UUIDv7, correlation IDs
  identity/        users, roles, clearance, sessions, separation of duties
  audit/           audit events, RESTRICTED read auditing
  artifact/        upload, storage interface, SHA-256, artifact text access
  job/             job creation, internal result endpoint, sweeper, result validation
  device/          devices, device versions, interfaces, architecture, assets
  component/       component identity and versions, scope rules
  sbom/            SBOM import orchestration and resolution
  vulnerability/   vulnerabilities, identifiers, ranges, enrichment, evaluations
  assessment/      assessments, observations, findings, fingerprints, validation, risk
  intelligence/    sources, owners, observations, claims, lineage, independence, hypotheses
  reporting/       reports, versions, sections, citations, reviews, releases
  ai/              (M3A) invocations, suggestions, citation verification
```

### Python processing worker

``` text
worker/
  runner/          claim loop, heartbeats, subprocess execution, result submission
  contracts/       generated models from the shared JSON Schemas
  parsers/
    cyclonedx/
    scanner_generic/
    stix/
    text/          PDF, HTML and plain-text segmentation
  matching/        version-range evaluation
  enrichment/      osv/, nvd/, epss/, kev/
  extraction/      deterministic extractors (CVE, ATT&CK, hashes)
  ai/              (M3A) model clients, prompt templates
  api/             FastAPI health and readiness
  tests/
```

### Shared contracts

``` text
contracts/
  jobs/<job_type>/<contract_version>/payload.schema.json
  jobs/<job_type>/<contract_version>/result.schema.json
  api/openapi.yaml
```

### React frontend

``` text
src/
  app/  auth/  api/ (generated client)  types/  components/
  features/ devices/ architecture/ sbom/ assessments/ findings/
            vulnerabilities/ intelligence/ investigations/ reports/ admin/
```

## 2. Artifact ingestion

1. Validate size and allowed media type for the artifact type.
2. Compute SHA-256 while streaming to a temporary file.
3. Move the file to its storage key (derived from the SHA-256). Identical
   bytes share one stored file.
4. Insert the `artifact` row (new row even if the hash exists: a new
   provenance event). Unique (organization, idempotency_key) makes a
   retried upload return the original artifact.
5. Insert the relevant domain row (for example `sbom`) and enqueue the
   processing job in the same transaction.
6. Return `202 Accepted` with the artifact and job IDs.

SHA-256 confirms that bytes match a digest. It does not prove that a
source is authentic, trustworthy or correct.

## 3. Processing job contract (ADR-021)

### 3.1 States

| From | To | Actor | Condition |
| --- | --- | --- | --- |
| QUEUED | RUNNING | Worker | Claim |
| RUNNING | SUCCEEDED, PARTIAL or FAILED | Java | Valid result accepted (or invalid result → FAILED) |
| RUNNING | QUEUED | Java sweeper or Java on a retryable error | Lease expired or retryable error, attempts below maximum |
| RUNNING | FAILED | Java | Non-retryable error, attempts exhausted, or invalid result |
| QUEUED or RUNNING | CANCELLED | Java | User or admin cancels |

### 3.2 Claiming and leases

- One UPDATE claims a job: its subquery selects the next QUEUED job for
  the worker's job types with `available_at <= now()`, ordered by
  priority and creation time, `FOR UPDATE SKIP LOCKED LIMIT 1`. The
  UPDATE sets RUNNING, a new random `lease_token`, `lease_owner`,
  `lease_expires_at = now() + lease`, increments `attempts`, and returns
  the job.
- Default lease 5 minutes, configurable per job type.
- The worker heartbeats every third of the lease. The heartbeat extends
  `lease_expires_at` only where state is RUNNING and `lease_token`
  matches. If no row is updated, the worker has lost the lease and
  abandons the work.
- The worker role has column-level UPDATE on `state`, `lease_owner`,
  `lease_token`, `lease_expires_at`, `attempts`, `started_at`. A trigger
  permits it only the claim transition and its own lease extension.

### 3.3 Result submission

`POST /internal/v1/jobs/{jobId}/result` with the service token.

| Field | Content |
| --- | --- |
| `jobId`, `attempt`, `leaseToken` | Identify the attempt |
| `contractVersion` | Must match a supported result schema |
| `outcome` | SUCCEEDED, PARTIAL or FAILED |
| `processor` | Name and version |
| `result` | Job-type payload |
| `recordErrors[]` | Record reference, code, message |
| `warnings[]` | Non-fatal issues |
| `error` | Code, message, `retryable` (for FAILED) |
| `resultDigest` | SHA-256 of the canonical JSON of `result` and `recordErrors` |

Java handles the request in one transaction that begins by locking the
job row:

| Job state on arrival | Lease token | Digest | Response |
| --- | --- | --- | --- |
| RUNNING | Matches | — | Validate, persist, set final state and digest; 200 |
| Finished | Matches the finishing attempt | Same | 200, no change (replayed duplicate) |
| Finished | Matches the finishing attempt | Different | 409; discarded; audited as an anomaly |
| Re-queued, newer lease, or CANCELLED | Stale | — | 409 stale lease; discarded |

Rows created from a job carry `job_id` and a unique (job_id,
source_record_ref), so a result can never be applied twice.

### 3.4 Retries and timeouts

- The worker runs each parser in a subprocess with a hard timeout per job
  type (for example 120 seconds for an SBOM parse) and a memory limit.
- **Retryable** (feed or network errors, storage read errors, worker
  shutdown): back to QUEUED with exponential backoff and jitter (about
  30 seconds, 2 minutes, 8 minutes) through `available_at`.
- **Non-retryable** (malformed input, schema violation, size limit, a
  second timeout on the same input): FAILED immediately.
- Attempts reaching `max_attempts` (default 3): FAILED with
  ATTEMPTS_EXHAUSTED, visible in the UI with the last error.

### 3.5 Partial failures

- The whole document cannot be parsed: FAILED.
- Some records fail (for example one malformed SBOM component): PARTIAL.
  Java stores the good records and a `processing_job_record_error` per
  failure.
- PARTIAL is final and never retried automatically. A re-run creates a
  new job with `supersedes_job` set.

### 3.6 Schema validation

- JSON Schemas per (job_type, contract_version) live in `contracts/` and
  are versioned with the code.
- The worker validates before submitting; Java validates on receipt and
  rejects unknown contract versions.
- An invalid result sets FAILED with RESULT_INVALID (non-retryable) and
  is audited.
- Results above the size limit (initially 10 MB) fail with
  RESULT_TOO_LARGE.

### 3.7 Failure and recovery

- **Worker crash:** the lease expires; the Java sweeper (every 30
  seconds) re-queues with backoff or fails the job. A late result is a
  stale lease.
- **Java unavailable:** the worker keeps heartbeating and retries
  submission with backoff until it succeeds or the lease expires.
- **Java crash mid-transaction:** rollback leaves the job RUNNING; the
  worker's retry succeeds.
- **Cancellation:** Java sets CANCELLED; the next heartbeat updates no
  row and the worker stops.
- **Polling:** every 2 seconds while busy, backing off to 10 seconds when
  idle.

### 3.8 Initial job types

| Job type | Milestone | Input | Output |
| --- | --- | --- | --- |
| `NOOP` | M0 | — | Echo (proves the pipeline) |
| `SBOM_PARSE` | M2 | CycloneDX artifact | Components with source references |
| `VULN_MATCH` | M2 | Component versions | Evaluations with rationale |
| `ENRICH` | M2 | Vulnerability identifiers | Enrichment observations |
| `SCANNER_PARSE` | M2b | Scanner artifact | Assessment observations |
| `TEXT_EXTRACT` | M3A | Report artifact | `artifact_text` segments |
| `STIX_PARSE` | M3A | STIX bundle | Structured objects and observations |
| `AI_EXTRACT` | M3A | Artifact text segments | AI suggestions |
| `AI_DRAFT` | M3C | Section scope and citable records | Draft section suggestions |

## 4. SBOM processing

1. Validate size and media type; store; enqueue `SBOM_PARSE`.
2. Detect CycloneDX and specification version; reject unsupported
   versions with a clear error.
3. Parse into an intermediate representation, keeping original component
   references and fields.
4. Normalize identity: PURL, CPE, supplier, name, version, type.
5. Flag incomplete or ambiguous identities as record warnings; never
   discard a component.
6. Java resolves identity: a public PURL resolves to (or creates) a
   global component; otherwise a private component for the organization.
7. Java records `sbom_component` and `device_component` rows and
   enqueues matching.

## 5. Vulnerability matching

Staged, deterministic and explainable:

1. Exact PURL identity and version within an affected range.
2. CPE vendor and product mapping where trustworthy.
3. Vendor advisory affected-version statements.
4. Name and supplier similarity only as a lead (POSSIBLE_MATCH).
5. Analyst review for NEEDS_REVIEW and high-impact matches.

Match statuses: CONFIRMED_MATCH, POSSIBLE_MATCH, NO_MATCH,
INSUFFICIENT_VERSION_DATA, NEEDS_REVIEW.

Private components are matched only through vendor statements, private
vulnerabilities and manual findings. Evaluations are insert-only; a
change in source data produces a new evaluation, never an overwrite.

## 6. Findings

### 6.1 Fingerprints

| Finding type | Fingerprint inputs (initial rule; DECISIONS Q4) |
| --- | --- |
| VULNERABILITY | vulnerability + (component version or asset) |
| CONFIGURATION | finding type + asset + normalized rule ID |
| DESIGN, MANUAL | analyst-created; fingerprint from a normalized title + scope |

An observation whose fingerprint matches an existing finding is linked as
ACCEPTED. A near match (same vulnerability, different scope; or same
asset, similar rule) is linked as PROPOSED for analyst decision. Titles
alone never merge findings.

### 6.2 Workflow state

| From | To | Condition |
| --- | --- | --- |
| NEW | TRIAGE | Analyst picks it up |
| TRIAGE | IN_VALIDATION | Analyst starts validation |
| IN_VALIDATION | VALIDATED | Latest verdict CONFIRMED or LIKELY; for critical priority with separation of duties on, a second reviewer's validation is required |
| TRIAGE or IN_VALIDATION | CLOSED | Latest verdict FALSE_POSITIVE, NOT_APPLICABLE or UNABLE_TO_DETERMINE, with rationale |
| VALIDATED | CLOSED | MVP: analyst closes with a reason. M4: remediation VERIFIED or RISK_ACCEPTED |
| CLOSED | TRIAGE | Reopened by a new linked observation or a material change in applicability |

Engines create findings in NEW only. Nothing automated moves a finding
past TRIAGE.

### 6.3 Validation verdict (insert-only)

Verdict: CONFIRMED, LIKELY, FALSE_POSITIVE, NOT_APPLICABLE,
UNABLE_TO_DETERMINE. Exploitability: THEORETICAL, VULNERABLE_CONFIG,
DEMONSTRATED, EXPLOITED_IN_WILD. Each record has method, rationale,
limitations, reviewer and time.

### 6.4 Remediation (M4)

PLANNED → IN_PROGRESS → FIXED_PENDING_RETEST → VERIFIED. A failed retest
returns to IN_PROGRESS. RISK_ACCEPTED (approver and expiry required) and
WONT_FIX are terminal.

## 7. Enrichment and prioritization

- Each enrichment value is an insert-only, source-attributed observation
  with retrieval time and source record version.
- Enrichment is retrieved only for vulnerabilities linked to MedSecure
  components.
- `risk_assessment` records the scoring model version, the exact
  enrichment observations used, device context (presence, reachability,
  interface exposure, controls), safety relevance, priority, rationale
  and missing data.
- The MVP scoring model is a transparent rule set; every factor is shown.
- Missing values remain missing with the date they were checked. EPSS and
  KEV values are never synthesized.
- Safety relevance vocabulary: NONE_IDENTIFIED, INDIRECT, PLAUSIBLE,
  NEEDS_CLINICAL_REVIEW, always shown with assumptions.

## 8. Intelligence model

### 8.1 Observations, claims and assertions

- An observation stores the statement, its span (`artifact_text`
  segment, start, end, quote hash), classification and extraction method.
- A claim is the normalized proposition. Analysts create claims directly;
  AI-proposed claims remain PROPOSED until accepted.
- A claim assertion links an observation to a claim with a stance and a
  basis status, optionally linked to evidence bases.

### 8.2 Independence computation

See DATA_MODEL section 6. Implemented as a deterministic service using a
recursive query over ACCEPTED `artifact_relationship` rows and a
union-find grouping over shared root, owner and basis. The service
returns the count and the explanation; `claim_assessment` stores both.

### 8.3 Lineage relationship types

DERIVED_FROM, CITES, NEW_VERSION_OF. Contradiction is represented by
DENIES assertions on the same claim and CONTRADICTS links on hypotheses,
not by a separate relationship type.

## 9. Hypothesis workflow

1. Analyst records an intelligence question.
2. Analyst creates a bounded hypothesis under it.
3. Analyst links supporting, contradicting and contextual claims,
   findings and enrichment observations.
4. Analyst records a `hypothesis_assessment`: confidence, likelihood
   (optional), assumptions, gaps, collection requirements, rationale.
5. A reviewer accepts or rejects significant hypotheses.
6. New evidence reopens the hypothesis; each reassessment is a new row.

States: DRAFT → OPEN → ACCEPTED or REJECTED (→ OPEN on reopen), and
SUPERSEDED.

## 10. Reporting workflow

### 10.1 Report version states

| From | To | Condition |
| --- | --- | --- |
| DRAFT | IN_REVIEW | Author submits; section floor check and (M3C) citation verification pass |
| IN_REVIEW | DRAFT | Reviewer returns it |
| IN_REVIEW | APPROVED | REVIEWER, not the author when separation of duties is on; disclosure review recorded (M3C) |
| APPROVED | PUBLISHED | Publish command; content freezes |
| PUBLISHED | SUPERSEDED | A newer version of the report is published |
| PUBLISHED | RETRACTED | Reviewer retracts with a reason; content remains readable and marked |

### 10.2 Sections and classification

- A version consists of ordered sections, each with type, heading, body,
  classification and citations.
- Section floor: the highest classification among cited records and any
  named source identity. Section classification must be at or above it,
  unless the section is sanitized: it names sources only through source
  descriptors and a reviewer approves it with a rationale.
- Version classification is the maximum over sections.
- Users see sections at or below their clearance; others render as
  "Section withheld (classification)".

### 10.3 Releases (M3C)

A release specifies a classification ceiling, a TLP 2.0 marking, an
audience and recipients. The renderer includes only sections at or below
the ceiling, produces a REPORT_EXPORT artifact (HTML, and PDF in M3C)
with its SHA-256, and records `report_release`. RESTRICTED sections are
never included in an external release in the MVP.

AI may draft sections (as suggestions). It cannot approve, sanitize,
release or publish.

## 11. Errors, idempotency and concurrency

- API errors use RFC 9457 problem details with a stable `code` and the
  correlation ID.
- Uploads and ingestion requests require an idempotency key.
- PATCH and state-transition commands require `If-Match` with the
  resource's ETag; a mismatch returns 412.
- Unique-constraint violations from concurrent decisions (for example two
  accepted links for one observation) return 409.
- Partial success is explicit (PARTIAL jobs, record errors).
- Feed outages never erase prior enrichment; stale data is marked with
  its retrieval date.
- All timestamps are UTC.
