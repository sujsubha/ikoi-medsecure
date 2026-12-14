# Architecture Decisions and Open Questions

**Baseline:** v0.2 (approved 2026-12-07)

This file is the authoritative record of architecture decisions. When a
decision changes, update it here first, then update the PRD, HLD, LLD,
DATA_MODEL, API_SPEC and TEST_STRATEGY together.

## Decision index

| ADR | Title | Status |
| --- | --- | --- |
| ADR-001 | Product name | Accepted |
| ADR-002 | Initial device | Accepted |
| ADR-003 | Initial technology stack | Accepted |
| ADR-004 | Architecture style | Accepted |
| ADR-005 | Relational data first | Accepted |
| ADR-006 | Evidence and provenance | Accepted |
| ADR-007 | Human validation | Accepted |
| ADR-008 | Medical safety boundary | Accepted |
| ADR-009 | Canonical write ownership | Accepted (v0.2) |
| ADR-010 | PostgreSQL-backed job queue | Accepted (v0.2) |
| ADR-011 | Authentication and authorization | Accepted (v0.2) |
| ADR-012 | Organization-only tenancy and table conventions | Accepted (v0.2) |
| ADR-013 | Claim-centred intelligence model with explainable independence | Accepted (v0.2) |
| ADR-014 | Persistent findings and separate state machines | Accepted (v0.2) |
| ADR-015 | AI output is a proposal | Accepted (v0.2) |
| ADR-016 | Source reliability scale | Accepted (v0.2) |
| ADR-017 | One artifact model | Accepted (v0.2) |
| ADR-018 | Component identity, scope and device-version scoping | Accepted (v0.2) |
| ADR-019 | Insert-only assessments and typed citations | Accepted (v0.2) |
| ADR-020 | Classification, report sections and source spans | Accepted (v0.2) |
| ADR-021 | Processing job contract | Accepted (v0.2) |
| ADR-022 | Retention and purge | Accepted (v0.2) |

## Baseline decisions (v0.1)

### ADR-001 — Product name

**Decision:** Use MedSecure, not MedSecure AI.
**Rationale:** AI is an embedded capability and should not be appended
to the product name.

### ADR-002 — Initial device

**Decision:** Start with a simulated CGM device, CGM-100.
**Rationale:** Narrow enough for a complete vertical slice while still
illustrating wireless, software, firmware, cloud and mobile ecosystem
concerns.

### ADR-003 — Initial technology stack

**Decision:** Java/Spring Boot, Python/FastAPI, React/TypeScript,
PostgreSQL, Docker Compose.
**Rationale:** Java owns core APIs and domain workflows; Python handles
parsing, matching evaluation, enrichment retrieval and AI-assisted
processing; React provides the analyst UI.

### ADR-004 — Architecture style

**Decision:** A modular Spring Boot core and one Python processing
worker, not a microservice estate.
**Rationale:** Reduce operational complexity while preserving domain
boundaries.

### ADR-005 — Relational data first

**Decision:** Use PostgreSQL and explicit relationship tables. No graph
database in the MVP.
**Rationale:** Preserve evidence lineage and support investigations
without premature infrastructure. Revisit only if recursive lineage
queries prove too slow on real data.

### ADR-006 — Evidence and provenance

**Decision:** Preserve original artifacts, hashes, collection metadata,
processing history and source spans.
**Rationale:** Findings and reports must be traceable and historically
reproducible.

### ADR-007 — Human validation

**Decision:** Scanner and AI output are candidate evidence, not final
truth. Consequential findings and publication require human review.
**Rationale:** Reduce false positives, unsupported conclusions and
unsafe automation.

### ADR-008 — Medical safety boundary

**Decision:** The MVP uses simulated device data only and does not
control real devices or therapy.
**Rationale:** Keep the project a cybersecurity learning and portfolio
platform, not a clinical system.

## Decisions added in v0.2

### ADR-009 — Canonical write ownership

**Decision:** The Java backend is the only writer of domain tables. The
Python worker connects with a role that can read jobs and global
reference data, plus column-level grants to claim jobs and extend its
own lease (ADR-021). Python returns results to an internal Java
endpoint.
**Rationale:** One write path gives one place for validation,
authorization and audit.
**Rejected:** Python writing parsed results directly into domain tables.
**Consequences:** Enrichment is scoped to vulnerabilities linked to
MedSecure components so that results passed through Java stay small.

### ADR-010 — PostgreSQL-backed job queue

**Decision:** Background work runs through a `processing_job` table
claimed with `FOR UPDATE SKIP LOCKED`, with leases, lease tokens,
heartbeats, backoff and a recovery sweeper. `processing_job` replaces
the earlier `processing_event` entity.
**Rationale:** Durable, transactional and observable without adding a
broker.
**Rejected:** RabbitMQ, Kafka or Redis. No throughput requirement
justifies another container.

### ADR-011 — Authentication and authorization

**Decision:**
- Local accounts with Spring Security server-side sessions, an HttpOnly
  session cookie and CSRF protection. No Keycloak in the MVP.
- Roles: ANALYST, REVIEWER, ADMIN.
- Each user has a clearance (PUBLIC, INTERNAL or RESTRICTED). Reading a
  record requires clearance at or above its classification.
- Separation of duties is on by default: an author cannot approve their
  own report or second-review their own critical finding. Seeded
  accounts include one analyst and one reviewer.
- The Java–Python channel uses a service token from the environment.
- Authorization reads only from `app_user`, its roles and clearance, so
  OIDC can be added later as an authentication change.

**Rejected:** A Keycloak container in the MVP; tokens stored in the
browser.

### ADR-012 — Organization-only tenancy and table conventions

**Decision:**
- Tenant scope is the organization only. No project-level tenancy.
- Every tenant-scoped table has `organization_id NOT NULL`. The MVP seeds
  one organization; tests use two from M0.
- Global reference data (public components, public vulnerabilities,
  enrichment observations, ATT&CK) has no tenant column.
- Links between two tenant-scoped rows use composite foreign keys on
  (organization_id, id).
- Primary keys are UUIDv7.
- Every row records `created_at` and an actor (`created_by_type` of
  USER, SYSTEM or AI, plus `created_by_user_id` or `created_by_ref`).
- Audit events record actor, action, entity, changed fields, reason,
  correlation ID and timestamp. Reads of RESTRICTED sources and
  artifacts are audited.
- Row-level security is deferred and added before any multi-organization
  deployment.

**Rejected:** Project-level tenancy; adding tenancy at multi-tenant
release.

### ADR-013 — Claim-centred intelligence model with explainable independence

**Decision:**
- An **observation** is what one intelligence artifact says, with its
  source span. A **claim** is the normalized proposition. A **claim
  assertion** links an observation to a claim with a stance (ASSERTS,
  DENIES, QUALIFIES) and an evidence basis.
- There is no generic `evidence` table. Evidence is a typed link from a
  hypothesis to a claim, a finding or an enrichment observation
  (ADR-019).
- Independence is computed, not asserted. Assertions are grouped when
  they share a root artifact (lineage), a source owner, or a known
  evidence basis. Only groups whose root is ORIGINAL and whose owner is
  known count as independent lines. The count and a structured
  explanation are stored in each claim assessment.

**Rejected:** A generic evidence table; lineage-only corroboration; a
stored corroboration record that can go stale.

### ADR-014 — Persistent findings and separate state machines

**Decision:**
- A finding is tenant-scoped, identified by a deterministic fingerprint,
  and not owned by any assessment. When it was seen is derived from its
  linked assessment observations.
- A partial unique index allows each assessment observation to belong to
  at most one ACCEPTED finding.
- Workflow state (on `finding`), validation verdict (insert-only
  `finding_validation`) and remediation status (`remediation`, M4) are
  separate.
- Scanners and engines can only create findings in NEW.

**Rejected:** `finding.assessment_id`; one combined status field;
uniqueness enforced only in Java.

### ADR-015 — AI output is a proposal

**Decision:**
- From M0, link tables that AI may later populate carry `status`
  (PROPOSED, ACCEPTED, REJECTED), `decided_by` and `decided_at`.
- From M3A, `ai_invocation` records provider, model, version, prompt
  template version and inputs; `ai_suggestion` records each proposal,
  its verification result and its decision. An accepted canonical row
  carries a foreign key to the suggestion it came from.
- Before any AI text is shown: deterministic citation verification, and
  authorization applied in the retrieval query itself.

**Rejected:** AI writing directly to canonical tables; filtering
retrieved content by permission after retrieval.

### ADR-016 — Source reliability scale

**Decision:** Admiralty-style A–F for source reliability, stored with
rubric version, rationale, assessor and date. Information credibility
1–6 is assessed without counting corroboration, which ADR-013 supplies
separately.
**Rejected:** Using Admiralty credibility 1 ("confirmed by other
sources") as-is, which would count corroboration twice.

### ADR-017 — One artifact model

**Decision:** A single `artifact` table for SBOMs, scanner exports,
intelligence reports, STIX bundles, attachments and report exports.
Files are stored at a path derived from their SHA-256 behind a storage
interface (filesystem implementation now, S3-compatible when deployed).
Re-collecting identical bytes creates a new `artifact` row, because it
is a separate provenance event. `artifact` has nullable retention and
tombstone columns for ADR-022.
**Rejected:** Separate artifact tables per domain; a separate blob table.

### ADR-018 — Component identity, scope and device-version scoping

**Decision:**
- `component` (identity) and `component_version` are separate tables.
- `component.organization_id` is NULL for globally, publicly
  identifiable components and set for tenant-private ones. Partial
  unique indexes enforce uniqueness per scope. A trigger prevents an
  organization from referencing another organization's private
  components. `component_version` inherits its component's scope.
  `vulnerability` follows the same pattern.
- Device inventory (components, interfaces, architecture) belongs to a
  `device_version` and is copied forward when a new version is created.

**Rejected:** One component table with an optional version; separate
global and private tables; valid-from and valid-to version ranges.

### ADR-019 — Insert-only assessments and typed citations

**Decision:**
- Assessment tables are insert-only: `source_assessment`,
  `claim_assessment`, `finding_validation`, `risk_assessment`,
  `hypothesis_assessment`. The current value is the latest row.
- Hypothesis evidence uses explicit link tables: `hypothesis_claim`,
  `hypothesis_finding`, `hypothesis_enrichment`.
- Report sections cite through `citable_record`, a supertype that every
  citable insert-only table shares its primary key with, using a
  composite foreign key on (id, record_type). A deferred constraint
  trigger checks that each supertype row has its subtype row.
- Database triggers block updates to insert-only tables and to published
  report content. Only the purge role (ADR-022) may redact.

**Rejected:** Polymorphic (type, id) references; temporal tables;
snapshot-only reports without references.

### ADR-020 — Classification, report sections and source spans

**Decision:**
- Classification levels: PUBLIC < INTERNAL < RESTRICTED, applied to
  sources, artifacts, observations, claims and report sections.
- TLP 2.0 is separate from classification and is applied per release.
- Each report section has its own classification, which must be at or
  above the highest classification of what it cites, unless a reviewer
  approves a sanitized section. A report version's classification is
  derived from its sections.
- A release renders only sections at or below its ceiling (the
  tear-line).
- Source spans point at stored `artifact_text` segments with start and
  end offsets and a quote hash, so citations can be verified.

**Rejected:** Classification on whole reports only; TLP used as internal
classification; free-form span JSON.

### ADR-021 — Processing job contract

**Decision:** Workers claim jobs with a lease token, heartbeat to extend
the lease, and submit results with the lease token and a SHA-256 digest
of the canonical result. Java accepts exactly one result per job,
replays duplicates idempotently, rejects stale leases, distinguishes
retryable from non-retryable errors, treats PARTIAL as final, validates
against shared versioned JSON Schemas, and recovers expired leases with
a sweeper. LLD section 3 is the full specification.
**Rejected:** At-least-once processing with duplicates resolved
downstream.

### ADR-022 — Retention and purge

**Decision:**
- No ordinary hard deletes. The application role has no DELETE grant on
  domain tables, every foreign key is ON DELETE RESTRICT, and records
  are retracted or deactivated instead.
- A future purge (post-MVP) runs as a stored procedure under a separate
  database role, after a `purge_request` approved by someone other than
  the requester. It deletes file bytes, redacts dependent text, leaves a
  tombstone (hash, timestamps, purge request) so references stay valid,
  audits without content, and flags affected published reports for a
  correction or retraction decision.

**Rejected:** Permanently banning deletion; ordinary deletes with
cascades.

## Decided for M0

| # | Topic | Decision | ADR |
| --- | --- | --- | --- |
| 1 | Authentication | Local accounts, Spring Security sessions, no Keycloak | ADR-011 |
| 2 | Tenant scope | Organization only | ADR-012 |
| 3 | Primary keys | UUIDv7 | ADR-012 |
| 4 | Database | PostgreSQL 18 (compatibility check passed 2026-12-14) | — |
| 5 | Classification | PUBLIC, INTERNAL, RESTRICTED; TLP 2.0 separate | ADR-020 |
| 6 | Audit | Actor, action, entity, changed fields, reason, correlation ID, timestamp; RESTRICTED reads audited | ADR-012 |
| 7 | Deletion | No ordinary hard deletes; future privileged purge | ADR-022 |
| 8 | Separation of duties | On by default; seeded analyst and reviewer | ADR-011 |

**PostgreSQL 18 compatibility check: passed (2026-12-14).** CI ran all
Flyway migrations, the SQL rule suite and the backend integration tests
against the `postgres:18` image (pull request #1). PostgreSQL 18 is
confirmed; the PostgreSQL 17 fallback is not needed. `uuidv7()` is
generated natively by the database.

| Component | Version (managed by Spring Boot 4.1.0) |
| --- | --- |
| Flyway (`flyway-core`, `flyway-database-postgresql`) | 12.4.0 |
| PostgreSQL JDBC driver (`org.postgresql:postgresql`) | 42.7.11 |

Re-run the check when upgrading Spring Boot or PostgreSQL, and update
this table.

## Resolved v0.1 open questions

| v0.1 question | Resolution |
| --- | --- |
| 1. Authentication | ADR-011 |
| 2. Artifact storage | ADR-017: filesystem behind a storage interface; S3-compatible when deployed |
| 7. Reliability scale | ADR-016 |
| 8. Classification labels and disclosure rules | ADR-020 |

## Open questions

None of these blocks M0.

| # | Question | Recommendation | Needed before |
| --- | --- | --- | --- |
| Q1 | Identity rule for components without a PURL | (type, normalized supplier, normalized name), unique per scope | M1 migration |
| Q2 | Source of affected-version ranges for matching | OSV for PURL-native ranges; NVD and CNA records for CVSS and descriptions; avoid depending on NVD CPE matching | M2 migration |
| Q3 | First CycloneDX version | CycloneDX 1.6 JSON; confirm the latest released specification before M2 | M2 |
| Q4 | Finding fingerprint rule per finding type | Vulnerability findings: (vulnerability, component version or asset). Configuration and manual findings: (finding type, asset, normalized rule ID) | M2 migration |
| Q5 | First scanner format for M2b | A documented MedSecure generic JSON schema, plus one public sample export mapped to it | M2b |
| Q6 | Initial report format | HTML rendering in the app; PDF export of releases in M3C | M2 |
| Q7 | CGM-100 fixture details | Two firmware versions; one component upgraded between them; BLE, mobile app, cloud API and update service modeled | M1 |
| Q8 | LLM provider and permitted data | Decide under company policy; synthetic data only; RESTRICTED content never sent to an external provider | M3A |
| Q9 | Text segmentation for `artifact_text` | Per page for PDF, per section for HTML and text | M3A |
| Q10 | Who may create claims | Analysts directly; AI-proposed claims stay PROPOSED until accepted | M3A |

## Important implementation note

The user has a company-provided Claude license intended for coding and
documentation assistance. Before using it with this project, follow
company policy regarding source code, proprietary information,
credentials, customer data and third-party confidential material. Keep
the MedSecure repository and sample data synthetic unless permission
explicitly allows otherwise.
